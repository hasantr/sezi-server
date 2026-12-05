//! The storage ledger's two routes (`ledger.rs`).
//!
//! ```text
//! GET /storage/me                     (any active member)
//! 200 { "classes": { "chat": n, "files": n, "apps": n, "other": n }, "used_bytes": n,
//!       "ceiling_bytes": n, "apps_ceiling_bytes": n, "own_ceiling_bytes": n | null,
//!       "owner_ceiling": bool, "expiring_bytes": n }
//!
//! PUT /admin/users/:id/storage        (the OWNER, role read from D1)
//! body { "ceiling_bytes": n | null }  — n ≥ 1 MiB gives this member a ceiling of their own,
//!                                       null takes it back to the server's
//! 200 { "user_id": "…", "own_ceiling_bytes": n | null }
//! 400 bad_request · 404 not_found (no such human member)
//! ```
//!
//! What a member uses is only sizes, by class — never which room, file or conversation.

use serde::Deserialize;
use worker::*;

use crate::auth::middleware::{require_active_auth, require_owner};
use crate::d1util::{d1_int, d1_text};
use crate::respond::json_err;
use crate::utils::now_secs;

/// The smallest ceiling an owner may give one member: below it no photo would fit, and "nothing
/// at all" is what removing them from the server says.
pub(crate) const MIN_OWN_CEILING_BYTES: i64 = 1024 * 1024;

/// Set one member's own ceiling. Binds: member, bytes, now.
pub(crate) const SET_OWN_CEILING_SQL: &str = "INSERT INTO member_storage_limits (user_id, total_bytes, updated_at) \
     VALUES (?1, ?2, ?3) ON CONFLICT(user_id) DO UPDATE SET \
       total_bytes = excluded.total_bytes, updated_at = excluded.updated_at";

/// Take it back. Bind: member.
pub(crate) const CLEAR_OWN_CEILING_SQL: &str = "DELETE FROM member_storage_limits WHERE user_id = ?1";

/// `GET /storage/me`.
pub async fn mine(req: Request, ctx: RouteContext<()>) -> Result<Response> {
    let user_id = match require_active_auth(&req, &ctx.env).await {
        Ok(auth) => auth.user_id,
        Err(resp) => return Ok(resp),
    };
    let db = ctx.env.d1("DB")?;
    match crate::ledger::read(&db, &user_id).await {
        Some(usage) => Response::from_json(&usage.json()),
        None => json_err(503, "storage_unavailable"),
    }
}

/// What the owner asks for one member: `Some(n)` a ceiling of their own, `None` the server's.
/// `Err` = a body that says neither (→ 400).
pub(crate) fn requested_ceiling(body: &serde_json::Value) -> std::result::Result<Option<i64>, ()> {
    match body.get("ceiling_bytes") {
        Some(serde_json::Value::Null) => Ok(None),
        Some(v) => match v.as_i64() {
            Some(n) if n >= MIN_OWN_CEILING_BYTES => Ok(Some(n)),
            _ => Err(()),
        },
        None => Err(()),
    }
}

/// `PUT /admin/users/:id/storage`.
pub async fn set_member_ceiling(mut req: Request, ctx: RouteContext<()>) -> Result<Response> {
    let owner = match require_active_auth(&req, &ctx.env).await {
        Ok(auth) => auth.user_id,
        Err(resp) => return Ok(resp),
    };
    // OWNER-only: a ceiling spends the server's storage, like every other storage setting.
    if let Err(resp) = require_owner(&owner, &ctx.env).await {
        return Ok(resp);
    }
    let Some(target) = ctx.param("id").filter(|id| !id.is_empty() && id.len() <= 128).cloned() else {
        return json_err(400, "bad_request");
    };
    let body: serde_json::Value = req.json().await.unwrap_or(serde_json::Value::Null);
    let Ok(ceiling) = requested_ceiling(&body) else {
        return json_err(400, "bad_request");
    };
    let db = ctx.env.d1("DB")?;
    #[derive(Deserialize)]
    struct Found {
        #[allow(dead_code)]
        id: String,
    }
    let found = db
        .prepare("SELECT id FROM users WHERE id = ?1 AND kind = 'human' LIMIT 1")
        .bind(&[d1_text(&target)])?
        .first::<Found>(None)
        .await?;
    if found.is_none() {
        return json_err(404, "not_found");
    }
    match ceiling {
        Some(bytes) => {
            db.prepare(SET_OWN_CEILING_SQL)
                .bind(&[d1_text(&target), d1_int(bytes), d1_int(now_secs() as i64)])?
                .run()
                .await?;
        }
        None => {
            db.prepare(CLEAR_OWN_CEILING_SQL).bind(&[d1_text(&target)])?.run().await?;
        }
    }
    Response::from_json(&serde_json::json!({ "user_id": target, "own_ceiling_bytes": ceiling }))
}
