use serde::Deserialize;
use worker::*;

/// `join_mode` is not read: there is one mode, and a stored `open` must not be advertised
/// (`server::join_mode`).
#[derive(Deserialize)]
struct ServerSettingsRow {
    name: String,
    directory_mode: String,
    dm_policy: String,
}

/// Stable instance binding for signed contact-request transcripts. The public
/// JWT signing key is already the server's durable identity; hash its canonical
/// base64url JWK `x` value so no secret or raw key is persisted in contact rows.
pub(crate) fn server_instance_fingerprint(env: &Env) -> Result<String> {
    let jwk = crate::auth::jwt::public_jwk(env)?;
    Ok(crate::auth::hashing::sha256_hex(&jwk.x))
}

pub async fn info(_req: Request, ctx: RouteContext<()>) -> Result<Response> {
    let db = ctx.env.d1("DB")?;
    let row: Option<ServerSettingsRow> = db
        .prepare(
            "SELECT name, directory_mode, dm_policy
               FROM server_settings WHERE id = 1 LIMIT 1",
        )
        .first(None)
        .await?;
    let (name, directory_mode, dm_policy) = row
        .map(|r| (r.name, r.directory_mode, r.dm_policy))
        .unwrap_or_else(|| ("Sezi".into(), "off".into(), "members".into()));
    // owner_exists answers onboarding's very first question — is this server owned or
    // unowned — with ONE side-effect-free field. Without it the app has to probe /bootstrap
    // for 200-vs-410, and that gate runs the ghost-owner audit SELECTs plus a possible
    // self-heal batch. The definition of "owner" has a SINGLE authority in welcome.rs; there
    // is no copy of it here. FAIL-SECURE: if the query fails (None) we answer `true`, i.e.
    // "assume owned", so an unowned server is never mistakenly advertised as claimable — the
    // app still confirms definitively via /bootstrap.
    let owner_exists = crate::welcome::owner_exists(&ctx.env).await.unwrap_or(true);
    Response::from_json(&serde_json::json!({
        "name": name,
        "join_mode": crate::server::join_mode::JOIN_MODE,
        "directory_mode": directory_mode,
        "dm_policy": dm_policy,
        "server_fingerprint": server_instance_fingerprint(&ctx.env)?,
        // Transitional alias for early P1 clients; canonical field is
        // `server_fingerprint`.
        "server_instance_fingerprint": server_instance_fingerprint(&ctx.env)?,
        "owner_exists": owner_exists,
        // Beside owner_exists because the two answer one question together: an unowned server
        // that requires the claim secret can be claimed only from the machine that installed it
        // (`auth::claim`), and a device without the secret should say so rather than try.
        "claim_secret_required": crate::auth::claim::claim_secret_required(&ctx.env),
    }))
}

/// The capabilities this server supports. The client calls `/capabilities` and enables or
/// greys out its UI toggles according to the returned `p2p.kinds` list.
///
/// P2P is announced as scaffolding: `supported = true` so the client can store the user's
/// preference, every kind permitted, `transport = "iroh-pending"` because no real transport
/// bridging is active yet. All traffic still goes over CF — the mobile `shouldUseP2P()` helper
/// sees `transportAvailable=false` — and switches over by itself once the transport lands,
/// with preferences already saved.
///
/// Versioning: the `version` field increases on a protocol change, and the client uses it
/// to cope with incompatible versions.
pub async fn capabilities(_req: Request, ctx: RouteContext<()>) -> Result<Response> {
    // Server name, from server_settings — the same source as /server/info.
    let db = ctx.env.d1("DB")?;
    let row: Option<ServerSettingsRow> = db
        .prepare(
            "SELECT name, directory_mode, dm_policy
               FROM server_settings WHERE id = 1 LIMIT 1",
        )
        .first(None)
        .await?;
    let (name, directory_mode, dm_policy) = row
        .map(|r| (r.name, r.directory_mode, r.dm_policy))
        .unwrap_or_else(|| ("Sezi".into(), "off".into(), "members".into()));
    let retention_days = fetch_retention_days(&ctx.env).await;
    let message_retention_days = fetch_message_retention_days(&ctx.env).await;
    let delete_window_hours = fetch_delete_window_hours(&ctx.env).await;
    let library_days = fetch_library_retention_days(&ctx.env).await;
    // R2 is OPTIONAL, so features that depend on the MEDIA binding are announced
    // DYNAMICALLY. If the owner adds the binding from the dashboard later — no redeploy
    // needed — the next /capabilities call returns true and the client card updates itself.
    // `any_available` also sees external stores from D1, so an install with no R2 binding but
    // an active S3 reports true.
    let media_ok = crate::storage::StorageRouter::from_env(&ctx.env)
        .await
        .map(|r| r.any_available())
        .unwrap_or(false);
    let mut body = capabilities_body(
        &ctx.env,
        name,
        directory_mode,
        dm_policy,
        (retention_days, message_retention_days, delete_window_hours, library_days),
        media_ok,
    )?;
    // The plugin limits this server's owner set (`plugin_limits.rs`): every key, the value in
    // force, so each member's app holds its records to them and can warn at 80 %. Additive: an
    // app from before ignores the block and keeps its built-in figures.
    body["plugin_limits"] = crate::plugin_limits::read(&db).await.announced();
    // The storage ceiling every member is held to (`quota::effective_user_cap`: the owner's
    // per-member cap, else the compiled default), in bytes, every class of the storage ledger
    // together (`ledger.rs`), and the apps part of it. A member the owner gave a ceiling of their
    // own reads theirs from `GET /storage/me`. Additive: an app from before ignores it.
    let (member_bytes, member_apps_bytes) = member_storage_ceilings(&db).await;
    body["storage"] =
        serde_json::json!({ "member_bytes": member_bytes, "member_apps_bytes": member_apps_bytes });
    // The owner's plugin policy mode (`plugin_allowlist.rs`, Wave C3): `open` or `allowlist`, so an
    // app knows before it reads `/plugin-policy` whether third-party apps need approval here.
    // Additive: an app from before ignores it, and an app that finds no block reads `open`.
    body["plugin_policy"] =
        serde_json::json!({ "mode": crate::plugin_allowlist::read_mode(&db).await.as_str() });
    // The owner's word on AI over this server's content (`ai_policy.rs`): `allowed` or
    // `forbidden`. The relay cannot enforce it — a member's app talks to their AI provider
    // directly — so this is what a stock app keeps. Additive: an app from before ignores it.
    body["ai_policy"] = serde_json::Value::String(crate::ai_policy::read(&db).await.to_string());
    // The bot program API this relay serves (`bots/api_answer.rs`, tools/bots/API_V1.md): its
    // major version, path and features, before a program holds a key. Additive: nothing read
    // it before.
    body["bot_api"] = crate::bots::api_answer::discovery();
    // The server's own disk as a library source (`disk.rs`): a gateway answers on the box. Only
    // a self-hosted relay has one; an app finds none elsewhere, or on an older relay, and does
    // not offer "from the server's disk".
    body["features"]["server_disk"] = serde_json::Value::Bool(crate::disk::reachable(&ctx.env).await);
    // A self-hosted relay's update timer called in within 15 min (`server_update.rs`), so the
    // owner's app offers the one-tap update rather than the written guide. Additive: false on
    // every relay without an updater token, Cloudflare's included; an older app ignores it.
    body["updater"] = serde_json::Value::Bool(crate::server_update::updater_alive(&ctx.env, &db).await);
    // Where it runs, which Cloudflare version and which commit (`release_info.rs`): additive keys,
    // null when unknown.
    let version_id = ctx
        .env
        .get_binding::<worker::WorkerVersionMetadata>(super::release_info::VERSION_METADATA)
        .ok()
        .map(|m| m.id());
    let hosting_var = crate::utils::env_text(&ctx.env, "SEZI_HOSTING");
    let release = super::release_info::fields(
        super::release_info::hosting(hosting_var.as_deref(), version_id.is_some()),
        version_id,
        super::release_info::commit(option_env!("SEZI_COMMIT")),
    );
    if let (Some(b), serde_json::Value::Object(r)) = (body.as_object_mut(), release) {
        b.extend(r);
    }
    Response::from_json(&body)
}

/// The member's storage ceiling in force and its apps part. A read that fails announces the
/// defaults — the figures the upload checks fall back to only by failing open, which an app is not
/// told about.
async fn member_storage_ceilings(db: &D1Database) -> (i64, i64) {
    #[derive(serde::Deserialize)]
    struct Row {
        max_user_storage_bytes: Option<i64>,
        max_member_apps_bytes: Option<i64>,
    }
    let row = db
        .prepare(
            "SELECT max_user_storage_bytes, max_member_apps_bytes FROM server_settings WHERE id = 1 LIMIT 1",
        )
        .first::<Row>(None)
        .await
        .ok()
        .flatten();
    let member = crate::quota::effective_user_cap(row.as_ref().and_then(|r| r.max_user_storage_bytes));
    let apps = row
        .and_then(|r| r.max_member_apps_bytes)
        .unwrap_or(crate::ledger::DEFAULT_MEMBER_APPS_BYTES)
        .min(member);
    (member, apps)
}

/// The announcement's body — everything except the release facts merged in by the caller.
fn capabilities_body(
    env: &Env,
    name: String,
    directory_mode: String,
    dm_policy: String,
    (retention_days, message_retention_days, delete_window_hours, library_days): (i64, i64, i64, Option<i64>),
    media_ok: bool,
) -> Result<serde_json::Value> {
    Ok(serde_json::json!({
        "version": 1,
        // Self-host update detection: a BUILD-TIME stamp, a monotonic yyyyMMddHHmm integer.
        // `sync-template.ps1` sets the `SEZI_BUILD` env var BEFORE the worker build and
        // writes the same value into a `VERSION` file at the template root, so the stamp and
        // the prebuilt WASM always come out of the SAME run (no drift). The client compares
        // its current build against the upstream VERSION to decide whether an update exists.
        // With no env var — monorepo prod, or a manual deploy — 0 means "unknown" and the
        // client shows no badge. Keep this separate from `version`, the protocol version.
        "build": option_env!("SEZI_BUILD").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0),
        // The other direction: the oldest APP this relay works with (`client_level.rs`). An app
        // below it tells its person to update; raised only with the core's `CLIENT_LEVEL`.
        "min_client_level": crate::server::client_level::MIN_CLIENT_LEVEL,
        "name": name,
        "server_fingerprint": server_instance_fingerprint(env)?,
        "server_instance_fingerprint": server_instance_fingerprint(env)?,
        // Setup state, the same value `/server/info` carries: `/bootstrap` hands out the genesis
        // invite only with the `x-sezi-claim` header (`auth::claim`). A configuration fact, so it
        // stays true after the server is claimed.
        "claim_secret_required": crate::auth::claim::claim_secret_required(env),
        "policy": {
            "directory_mode": directory_mode,
            "dm_policy": dm_policy,
            "directory_v2": true,
            "contacts_v2": true,
            "contact_trust": "server_asserted",
            "contact_request_signature": "ed25519-active-device-v1",
            "common_group_exception": true,
            "qr_v2": true,
            "account_leave_v1": true,
            "profile_name_v1": true,
            "contact_nudge_v1": true,
            "avatar_v1": true
        },
        // The protocol capability announcement. device_addressing=1 means the server supports
        // the batch wire format (envelopes[]) and per-device OTK/bundle v2; the single
        // envelope_b64 form gets a 400.
        //
        // sync_refresh=1: `/sync` also takes `sezgi.refresh.v1, <refresh_token>` and answers the
        // new pair as its first frame (`auth::sync_refresh`); a client uses it only when this
        // says so. live_frames=1: a 1:1 send flagged `live` is pushed or dropped, never stored
        // (`inbox_do/live_frames.rs`) — informational, as an older relay just stores it.
        "protocol": {
            "device_addressing": 1,
            "sync_refresh": 1,
            "live_frames": 1
        },
        // Data retention announcement. The model is "relay": a message is deleted by the DO
        // fan-out on delivery (`on_delivery`), and an undelivered one is kept for at most
        // `message_days`.
        // ⚠️ MEDIA HONESTY: the media ACK-delete chain is NOT wired up on the client, so
        // media is NOT deleted on delivery — it is kept until the `media_days` TTL. Hence
        // `media: "ttl"` rather than on_delivery: the announcement matches actual behaviour.
        // Genuine delete-after-delivery would need recipient/room bookkeeping.
        // `library_days` is the group library's own retention (`room_library.rs`), frozen into
        // each part at upload: null = kept until deleted, the default. It is deliberately NOT
        // the relay model above — R1 made the library a durable class beside it.
        "retention": {
            "model": "relay",
            "messages": "on_delivery",
            "media": "ttl",
            "media_days": retention_days,
            "message_days": message_retention_days,
            "library_days": library_days,
        },
        // The group library's one fixed limit: the largest part a PUT accepts. The client cuts
        // recordings into 32 MiB parts and encrypts each; this is that plus framing headroom.
        "library": {
            "max_object_bytes": crate::room_library::MAX_OBJECT_BYTES,
        },
        // The "delete for everyone" window: how many HOURS after a message was SENT it may
        // still be deleted for everyone. Owner-configurable, DEFAULT 48. The recipient side
        // is what will ENFORCE it; the server only announces the VALUE. Deliberately
        // top-level rather than inside the retention block — the client expects a flat
        // `delete_window_hours` field.
        "delete_window_hours": delete_window_hours,
        // Server feature announcement. true = supported, false = not configured or not
        // implemented yet. The R2 dependency map:
        //   - media/files → media/handlers.rs upload/download are R2 blobs → media_ok.
        //   - apps → plugin code distribution goes through plugin_blob.rs put/get_code, i.e.
        //     R2: anything over 8KB, and ALL bundles unconditionally (see core
        //     plugin_install.rs CODE_INLINE_THRESHOLD). The plugin log is DO-based and works
        //     without R2, and a single ≤8KB html goes inline, but the platform's main
        //     distribution path is R2, so an honest announcement is media_ok.
        //   - backup → there is NO server endpoint at all: backup is local-file export/import
        //     in core and the worker has no backup route, so it is INDEPENDENT of R2 and
        //     stays true.
        //   - calls → signaling relay (DO/WS) plus TURN (CF Calls API), fully functional
        //     without R2, hence true.
        //   - instrument_pack → the PROTOCOL, not a hosted file: this server answers the four
        //     /instrument-pack routes. Deliberately NOT gated on media_ok, unlike its neighbours:
        //     the client's next call is GET /instrument-pack/meta, which returns 404 `no_pack` on
        //     a server with no pack for ANY reason — none uploaded, no R2 binding, backend gone —
        //     and the plugin falls back to its procedural synth. One question, one answer.
        //   - library → the group library's parts are blobs in the same stores as media, so a
        //     server with no store answers every `/room-library` PUT with 503; announcing it
        //     there would be the lie this block exists to avoid. Hence media_ok.
        //   - app_catalog → the owner's catalog of signed apps (`app_catalog.rs`, Wave C5): its
        //     bundles live in the same stores, so no store, no catalog. Additive: an app from
        //     before ignores the key, and an app that finds none hides the catalog.
        "features": {
            "messaging": true,
            "media": media_ok,
            "files": media_ok,
            "calls": true,
            "backup": true,
            "apps": media_ok,
            "app_catalog": media_ok,
            "instrument_pack": true,
            "library": media_ok,
            // Drive (`drive.rs`): a member's own encrypted file space, a room whose files are
            // library parts — so it is there exactly when the library is. An app finds none on an
            // older relay and says the server has no Drive yet.
            "drive": media_ok,
            // A member's chat with themselves: it lives in their personal room (`drive.rs`), which
            // is made with or without a store. An app finds none on an older relay and offers the
            // chat only where that relay has Drive.
            "own_chat": true,
            // Scheduled messages held here and released at their time (`messages/scheduled.rs`):
            // in the sender's inbox Durable Object, no store needed. An app finds none on an older
            // relay and does not offer it.
            "scheduled_messages": true
        },
        // ⚠️ P2P HONESTY: `supported:true` means the capability EXISTS and client toggles can
        // be persisted, while `available:false` means the transport is NOT ACTIVE YET
        // (iroh-pending). Both are stated so that anyone reading the raw JSON — an auditor, a
        // third-party client — cannot conclude that P2P is working. The client already falls
        // back to CF unless `transport=='iroh'` (p2p_router.shouldUseP2P).
        "p2p": {
            "supported": true,
            "available": false,
            "status": "experimental",
            "kinds": ["message", "image", "attachment", "file"],
            "transport": "iroh-pending",
            "note": "scaffolding mode; client preferences saved, transport activates with P3"
        }
    }))
}

/// `server_settings.retention_days` — how many days undelivered media is kept (the cron
/// fallback window). Missing table or row, or any error, yields the default of 30. Both the
/// `/capabilities` announcement and `media/upload`'s `expires_at` computation read this.
pub async fn fetch_retention_days(env: &Env) -> i64 {
    let Ok(db) = env.d1("DB") else {
        return 30;
    };
    #[derive(Deserialize)]
    struct R {
        retention_days: i64,
    }
    let row: Option<R> = db
        .prepare("SELECT retention_days FROM server_settings WHERE id = 1 LIMIT 1")
        .first(None)
        .await
        .ok()
        .flatten();
    row.map(|r| r.retention_days).unwrap_or(30)
}

/// `server_settings.library_retention_days` — how many days a group-library part is kept; `None`
/// = until deleted. `None` too when the row, the column or D1 cannot be read: "keep" is the
/// column's own default, and the PUT that actually freezes an expiry reads the setting itself
/// and refuses to upload when it cannot (`room_library.rs`), so a failed read here can misstate
/// the announcement but never the stored expiry.
pub async fn fetch_library_retention_days(env: &Env) -> Option<i64> {
    let db = env.d1("DB").ok()?;
    #[derive(Deserialize)]
    struct R {
        library_retention_days: Option<i64>,
    }
    db.prepare("SELECT library_retention_days FROM server_settings WHERE id = 1 LIMIT 1")
        .first::<R>(None)
        .await
        .ok()
        .flatten()
        .and_then(|r| r.library_retention_days)
}

/// `server_settings.message_retention_days` — how many days an undelivered message stays in
/// the DO `pending` queue (the DO alarm cleanup window). Missing table, row or column, or any
/// error, yields the default of 30. Both the `/capabilities` announcement and the inbox_do
/// alarm cleanup read this.
pub async fn fetch_message_retention_days(env: &Env) -> i64 {
    let Ok(db) = env.d1("DB") else {
        return 30;
    };
    #[derive(Deserialize)]
    struct R {
        message_retention_days: i64,
    }
    let row: Option<R> = db
        .prepare("SELECT message_retention_days FROM server_settings WHERE id = 1 LIMIT 1")
        .first(None)
        .await
        .ok()
        .flatten();
    row.map(|r| r.message_retention_days).unwrap_or(30)
}

/// `server_settings.delete_window_hours` — the owner-configurable "delete for everyone"
/// window: how many HOURS after a message was SENT it may still be deleted for everyone. The
/// recipient side will ENFORCE this in future; `/capabilities` only announces the VALUE.
/// Missing table, row or column, or any error, yields the default of 48 — twin of the
/// message_retention_days pattern.
pub async fn fetch_delete_window_hours(env: &Env) -> i64 {
    let Ok(db) = env.d1("DB") else {
        return 48;
    };
    #[derive(Deserialize)]
    struct R {
        delete_window_hours: i64,
    }
    let row: Option<R> = db
        .prepare("SELECT delete_window_hours FROM server_settings WHERE id = 1 LIMIT 1")
        .first(None)
        .await
        .ok()
        .flatten();
    row.map(|r| r.delete_window_hours).unwrap_or(48)
}
