//! Whether this server's OWNER forbids AI on the server's content (Hasan, 2026-12-05: "the
//! founder must be able to switch it off — AI use can be forbidden on that server").
//!
//! One `server_config` row, [`KEY`]; no row, or any word but `forbidden`, is `allowed` — every
//! relay before this one, so nothing moves on an update and nothing needs a migration. The word
//! is announced on `/capabilities` as `ai_policy`, an additive key an older app ignores (no
//! client level moved).
//!
//! **What this is, honestly.** The relay never sees an AI request: a member's app sends the
//! words from their own device to the provider they chose, under their own key. So the relay
//! cannot enforce this, and does not pretend to — it only says the owner's word, and a stock
//! Sezi app keeps it (the core refuses, `ai/forbidden-on-server`, whatever would send this
//! server's content to a model: an app's AI in its rooms, an AI card in its chats, the AI
//! translation of its messages, the assistant's tools naming it). A modified app can ignore
//! it. A member's own AI chat, on their own key, carries nothing of this server and is not the
//! owner's to forbid.

/// The `server_config` key.
pub(crate) const KEY: &str = "ai_policy";
/// The word that forbids; everything else reads as allowed.
pub(crate) const FORBIDDEN: &str = "forbidden";
/// The word for the default, stored when the owner switches back.
pub(crate) const ALLOWED: &str = "allowed";

/// `400` for a write that is neither word.
pub(crate) const BAD_POLICY: &str = "ai-policy/bad-policy";

pub(crate) const READ_SQL: &str = "SELECT value FROM server_config WHERE key = 'ai_policy' LIMIT 1";
/// Binds: key, value, created_at.
pub(crate) const WRITE_SQL: &str =
    "INSERT INTO server_config (key, value, created_at) VALUES (?, ?, ?) \
     ON CONFLICT(key) DO UPDATE SET value = excluded.value";

/// The stored word read as the announced one: only `forbidden` forbids.
pub(crate) fn word_of(stored: Option<&str>) -> &'static str {
    if stored == Some(FORBIDDEN) {
        FORBIDDEN
    } else {
        ALLOWED
    }
}

/// A write's word, or `None` for anything that is neither.
pub(crate) fn parse_write(word: &str) -> Option<&'static str> {
    match word {
        FORBIDDEN => Some(FORBIDDEN),
        ALLOWED => Some(ALLOWED),
        _ => None,
    }
}

/// The word in force. A missing key or a D1 error reads `allowed`: an unreadable row must never
/// turn a server's AI off by itself.
pub(crate) async fn read(db: &worker::D1Database) -> &'static str {
    #[derive(serde::Deserialize)]
    struct Value {
        value: String,
    }
    let stored = db.prepare(READ_SQL).first::<Value>(None).await.ok().flatten();
    word_of(stored.as_ref().map(|v| v.value.as_str()))
}

#[cfg(test)]
#[path = "ai_policy_tests.rs"]
mod tests;
