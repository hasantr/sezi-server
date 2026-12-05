//! `sendDocument` (bot API 1.4): a program sends a FILE into a 1:1 chat — a book, a document.
//!
//! The one method whose body is not JSON: the bytes are the body (`application/octet-stream`),
//! what they are is in the query (`user_id`, `name`, `mime`), so a file is not held to the JSON
//! methods' 64 KiB. Up to [`MAX_DOCUMENT_BYTES`]. The Worker checks the target as `sendMessage`
//! does, encrypts the file as a member's app does (`sezi_file::encrypt_in_memory`: a fresh key,
//! XChaCha20-Poly1305 STREAM), stores the ciphertext as a media blob only that member may fetch
//! (scope `peer`), and hands the manifest to the bot's inbox, which seals it to every device of the
//! member (`inbox_do/bot/send_file.rs`). Their app downloads and opens it like any file.
//!
//! `sendAppFile` (bot API 1.5) is the same file for the bot's INTERFACE: stored the same way, held
//! to the same reply-only rule by the inbox, but sent as no message — its manifest (where the blob
//! is and its key) comes back to the program, which hands it to its interface in an `answerApp`,
//! and the member's app opens it there (a book straight into the reader), nothing in the chat.
//!
//! The plaintext passes through this Worker in memory, as it does through `getFile`; the store
//! keeps only ciphertext. A send the inbox refuses (reply-only, a send limit, no device) takes
//! the blob back out.

use worker::*;

use super::api::{bot_err, inbox_answer, send_target, Target, SEND_TARGET_SQL};
use super::api_input::{parse_document, DocumentReq};
use super::token::BotAuth;
use crate::d1util::d1_text;

/// The largest document: the same 10 MiB a bot may read from a member (`getFile`).
pub(crate) const MAX_DOCUMENT_BYTES: u64 = crate::media::bot_access::MAX_BOT_FILE_BYTES;

/// `for_app`: `sendAppFile` — no message, the manifest back to the program.
pub(crate) async fn send_document(
    mut req: Request,
    env: &Env,
    db: &D1Database,
    bot: &BotAuth,
    for_app: bool,
) -> Result<Response> {
    let url = req.url()?;
    let query: serde_json::Map<String, serde_json::Value> =
        url.query_pairs().map(|(k, v)| (k.into_owned(), serde_json::Value::String(v.into_owned()))).collect();
    let DocumentReq { user_id: to, name, mime } = match parse_document(&serde_json::Value::Object(query)) {
        Ok(d) => d,
        Err((status, code)) => return bot_err(status, code),
    };
    let declared = req.headers().get("content-length")?.and_then(|v| v.trim().parse::<u64>().ok());
    if declared.is_some_and(|n| n > MAX_DOCUMENT_BYTES) {
        return bot_err(413, "file-too-large");
    }
    let target: Option<Target> = db
        .prepare(SEND_TARGET_SQL)
        .bind(&[d1_text(&to), d1_text(&bot.bot_id)])?
        .first(None)
        .await?;
    if let Err((status, code)) = send_target(target.as_ref()) {
        return bot_err(status, code);
    }
    let router = crate::storage::StorageRouter::from_env(env).await?;
    if !router.any_available() {
        return bot_err(503, "no-file-store");
    }
    let bytes = req.bytes().await.unwrap_or_default();
    if bytes.is_empty() {
        return bot_err(400, "bad-request");
    }
    if bytes.len() as u64 > MAX_DOCUMENT_BYTES {
        return bot_err(413, "file-too-large");
    }
    let (mut manifest, ciphertext) = sezi_file::encrypt_in_memory(&bytes, &name, &mime)
        .map_err(|e| Error::RustError(format!("encrypt: {e}")))?;
    drop(bytes);
    // The same two caps a member's upload meets (`media/handlers.rs`): the server's and the
    // per-account one, here the bot's own account. Checked on the ciphertext's size, which is what
    // the store keeps and the counters count. A 4xx, as every answer that is the program's to
    // act on (`api_input::is_program_answer`): a 5xx reads as the relay failing, and a client
    // retrying it would only meet the same full store.
    let door = crate::ledger::Door::BotDocument;
    if crate::quota::check_upload(db, &bot.bot_id, door.class(), ciphertext.len() as i64).await.is_some() {
        return bot_err(413, "quota-exceeded");
    }
    let media_id = match crate::media::store_blob::store_media_blob(
        env,
        db,
        &router,
        door,
        &bot.bot_id,
        Some(("peer", &to)),
        ciphertext,
        "application/octet-stream",
    )
    .await?
    {
        Ok(id) => id,
        Err(refused) => return Ok(refused),
    };
    manifest.media_id = media_id.clone();
    let method = if for_app { "sendAppFile" } else { "sendDocument" };
    let call = serde_json::json!({ "method": method, "to": to, "manifest": manifest });
    let resp = super::bot_inbox(env, &bot.bot_id, Method::Post, "/bot/api", Some(call.to_string())).await;
    if blob_is_unused(for_app, &resp) {
        // Nothing was sent: the blob goes again. Best effort; expiry sweeps what this misses.
        if let Ok(stmt) = db
            .prepare("DELETE FROM media_objects WHERE blob_id = ? RETURNING size_bytes, store_id")
            .bind(&[d1_text(&media_id)])
        {
            #[derive(serde::Deserialize)]
            struct Gone {
                size_bytes: i64,
                store_id: String,
            }
            if let Ok(Some(g)) = stmt.first::<Gone>(None).await {
                crate::usage::media_removed(db, &[(bot.bot_id.clone(), g.size_bytes)]).await;
                let _ = router.delete(&g.store_id, &crate::storage::media_key(&media_id)).await;
            }
        }
    }
    inbox_answer(resp).await
}

/// Whether the inbox's answer proves the blob will never be read, so it may go at once.
///
/// Only an ANSWER of refusal proves that (`403 reply-only`, `409 no-devices`, `429` the send
/// limit, `400`): the inbox said no before it queued anything. A connection that dropped, a
/// timeout or a `5xx` says nothing of whether the message was queued — the inbox may have sealed
/// it to the member's devices and only the reply was lost — and deleting then leaves a delivered
/// message whose attachment cannot be downloaded. Those keep the blob to its retention window
/// (`media_objects.expires_at`), where the sweep removes it.
///
/// `sendAppFile` sends nothing to anyone: the manifest only comes back to the program, so a call
/// that did not answer `200` has no reader for the blob either way.
fn blob_is_unused(for_app: bool, resp: &Result<Response>) -> bool {
    answer_frees_blob(for_app, resp.as_ref().ok().map(|r| r.status_code()))
}

/// [`blob_is_unused`] over the answer's status alone; `None` = no answer came back.
fn answer_frees_blob(for_app: bool, status: Option<u16>) -> bool {
    match status {
        Some(status) => status != 200 && (for_app || (400..500).contains(&status)),
        None => for_app,
    }
}

#[cfg(test)]
mod tests {
    use super::answer_frees_blob;
    use crate::bots::api_input::{document_mime_ok, document_name_ok};

    #[test]
    fn a_blob_goes_only_when_the_inbox_refused() {
        // sendDocument: a refusal frees it; a success keeps it; an unknown outcome keeps it.
        for refused in [400, 403, 409, 429] {
            assert!(answer_frees_blob(false, Some(refused)), "{refused}");
        }
        assert!(!answer_frees_blob(false, Some(200)));
        assert!(!answer_frees_blob(false, Some(500)));
        assert!(!answer_frees_blob(false, Some(502)));
        assert!(!answer_frees_blob(false, None), "the reply was lost: the message may be queued");
        // sendAppFile: nothing was sent, so any answer that is not a success frees it.
        assert!(answer_frees_blob(true, Some(500)));
        assert!(answer_frees_blob(true, None));
        assert!(!answer_frees_blob(true, Some(200)));
    }

    #[test]
    fn names_and_types_are_held_to_their_shape() {
        assert!(document_name_ok("Yaşar Kemal - İnce Memed.epub"));
        assert!(!document_name_ok(""));
        assert!(!document_name_ok("../etc/passwd"));
        assert!(!document_name_ok("a\nb.pdf"));
        assert!(!document_name_ok(&"a".repeat(201)));
        assert!(document_mime_ok("application/epub+zip"));
        assert!(document_mime_ok("application/vnd.openxmlformats-officedocument.wordprocessingml.document"));
        assert!(!document_mime_ok("text"));
        assert!(!document_mime_ok("text/html; charset=utf-8"));
        assert!(!document_mime_ok("/x"));
    }
}
