//! `GET /admin/usage/members` — who used what of this server, per member (Hasan, 2026-12-05: "the
//! server's owner should see, in the server screen, who used what").
//!
//! Admin or owner (`require_admin`), like the rest of the read-only admin surface. Only what the
//! relay ALREADY keeps, read back — nothing here counts anything new:
//!
//! - the storage ledger's classes (`ledger.rs`): `chat_bytes`, `files_bytes` (the library and
//!   Drive), `apps_bytes` (plugin media, code and log), `other_bytes` (the avatar), each summed
//!   from its rows; `storage_bytes`, all of them, what the member's ceiling is held to;
//!   `member_ceiling_bytes`, the ceiling in force for THIS member, and `own_ceiling_bytes`, the
//!   owner's figure for them alone (null when they have the server's). `media_bytes` (everything
//!   but the library) and `library_bytes` (`files`) are the older split, kept for apps from before;
//!   `ceiling_bytes` in the page head is the server's ceiling (`quota::effective_user_cap`);
//! - `devices` (active), `groups_owned` (groups, not Drive spaces), `last_seen_ms` (the newest
//!   of their devices' last request, in ms; `created_at` is the account's, in seconds);
//! - `sfu_sessions` — SFU sessions opened in the day `sfu_sessions` keeps them.
//!
//! **What is NOT here, by design** (AGENTS.md, "Who the server owner is — and is not"): no message
//! counts, nothing per conversation, nothing about who talks to whom — the relay is zero-trust and
//! the owner does not sit inside conversations. And what the relay does not keep per member is not
//! made up: SFU egress is charged per month and per group, never per member, so it is absent.
//!
//! One member's detail (`GET /admin/usage/members/:id`) adds what lives in their own inbox: the
//! TURN credentials counted against their share in its 30-day window (`turn::user_bucket`, read
//! with `user_limit::read_held`, `null` when the inbox does not answer) and the share itself.
//!
//! ```text
//! GET /admin/usage/members?limit=100&cursor=<next>
//! 200 { "members": [{ id, display_name, email, role, created_at, last_seen_ms, media_bytes,
//!                     library_bytes, storage_bytes, devices, groups_owned, sfu_sessions }],
//!       "next": "<cursor>" | null, "total": n, "ceiling_bytes": n, "owner_ceiling": bool }
//! GET /admin/usage/members/:id
//! 200 { "member": { …the same… , "turn_credentials": n | null, "turn_share": n } }
//! ```
//!
//! Largest storage first — the question this answers is "where did the space go" — paged by an
//! opaque cursor over (storage, id).

use serde::{Deserialize, Serialize};
use worker::*;

use crate::auth::middleware::{require_active_auth, require_admin};
use crate::d1util::{d1_int, d1_null, d1_text};
use crate::respond::json_err;

const PAGE_DEFAULT: i64 = 100;
const PAGE_MAX: i64 = 500;

/// Every human member with the figures above. ?1 = the one member's id, or NULL for all.
macro_rules! member_rows_sql {
    () => {
        concat!(
            "SELECT u.id AS id, u.display_name AS display_name, u.email AS email, u.role AS role, \
               u.created_at AS created_at, \
               (SELECT MAX(d.last_seen_at) FROM devices d WHERE d.user_id = u.id) AS last_seen_ms, \
               ", crate::ledger::chat_used!("u.id"), " AS chat_bytes, \
               ", crate::ledger::files_used!("u.id"), " AS files_bytes, \
               ", crate::ledger::apps_used!("u.id"), " AS apps_bytes, \
               ", crate::ledger::other_used!("u.id"), " AS other_bytes, \
               ", crate::ledger::ceiling_sql!("u.id"), " AS member_ceiling_bytes, \
               (SELECT total_bytes FROM member_storage_limits WHERE user_id = u.id) AS own_ceiling_bytes, \
               (SELECT COUNT(*) FROM devices d \
                 WHERE d.user_id = u.id AND d.revoked_at IS NULL) AS devices, \
               (SELECT COUNT(*) FROM group_members gm JOIN groups g ON g.id = gm.group_id \
                 WHERE gm.user_id = u.id AND gm.role = 'owner' AND gm.status = 'active' \
                   AND g.kind = 'group') AS groups_owned, \
               (SELECT COUNT(*) FROM sfu_sessions s WHERE s.user_id = u.id) AS sfu_sessions \
             FROM users u WHERE u.kind = 'human'"
        )
    };
}

/// One page, largest storage first. Binds: cursor storage (NULL on the first page), cursor id,
/// limit.
pub(crate) const PAGE_SQL: &str = concat!(
    "SELECT * FROM (",
    member_rows_sql!(),
    ") WHERE ?1 IS NULL OR (chat_bytes + files_bytes + apps_bytes + other_bytes) < ?1 \
        OR ((chat_bytes + files_bytes + apps_bytes + other_bytes) = ?1 AND id > ?2) \
     ORDER BY (chat_bytes + files_bytes + apps_bytes + other_bytes) DESC, id ASC LIMIT ?3"
);

/// One member. Bind: the id.
pub(crate) const ONE_SQL: &str = concat!(
    "SELECT * FROM (",
    member_rows_sql!(),
    ") WHERE id = ?1 LIMIT 1"
);

/// The whole count and the owner's per-member cap. No binds.
pub(crate) const HEAD_SQL: &str =
    "SELECT (SELECT COUNT(*) FROM users WHERE kind = 'human') AS total, \
       (SELECT max_user_storage_bytes FROM server_settings WHERE id = 1) AS owner_cap";

#[derive(Deserialize, Debug)]
pub(crate) struct Row {
    pub id: String,
    pub display_name: Option<String>,
    pub email: String,
    pub role: String,
    pub created_at: i64,
    pub last_seen_ms: Option<i64>,
    pub chat_bytes: i64,
    pub files_bytes: i64,
    pub apps_bytes: i64,
    pub other_bytes: i64,
    pub member_ceiling_bytes: i64,
    pub own_ceiling_bytes: Option<i64>,
    pub devices: i64,
    pub groups_owned: i64,
    pub sfu_sessions: i64,
}

impl Row {
    fn storage(&self) -> i64 {
        self.chat_bytes
            .saturating_add(self.files_bytes)
            .saturating_add(self.apps_bytes)
            .saturating_add(self.other_bytes)
    }

    fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "id": self.id,
            "display_name": self.display_name,
            "email": self.email,
            "role": self.role,
            "created_at": self.created_at,
            "last_seen_ms": self.last_seen_ms,
            "chat_bytes": self.chat_bytes,
            "files_bytes": self.files_bytes,
            "apps_bytes": self.apps_bytes,
            "other_bytes": self.other_bytes,
            "media_bytes": self.storage().saturating_sub(self.files_bytes),
            "library_bytes": self.files_bytes,
            "storage_bytes": self.storage(),
            "member_ceiling_bytes": self.member_ceiling_bytes,
            "own_ceiling_bytes": self.own_ceiling_bytes,
            "devices": self.devices,
            "groups_owned": self.groups_owned,
            "sfu_sessions": self.sfu_sessions,
        })
    }
}

/// The keyset position after a page: the last member's storage and id.
#[derive(Serialize, Deserialize)]
struct Cursor {
    s: i64,
    i: String,
}

#[derive(Deserialize)]
struct Head {
    total: i64,
    owner_cap: Option<i64>,
}

async fn gate(req: &Request, env: &Env) -> std::result::Result<(), Response> {
    let user_id = require_active_auth(req, env).await.map(|a| a.user_id)?;
    require_admin(&user_id, env).await
}

/// `GET /admin/usage/members`.
pub async fn list(req: Request, ctx: RouteContext<()>) -> Result<Response> {
    if let Err(resp) = gate(&req, &ctx.env).await {
        return Ok(resp);
    }
    let cursor: Option<Cursor> = match crate::page_cursor::from_request(&req) {
        Ok(c) => c,
        Err(()) => return json_err(400, "bad_cursor"),
    };
    let limit = crate::page_cursor::limit(
        crate::page_cursor::query(&req, "limit").as_deref(),
        PAGE_DEFAULT,
        PAGE_MAX,
    );
    let (after_s, after_i) = match &cursor {
        Some(c) => (d1_int(c.s), d1_text(&c.i)),
        None => (d1_null(), d1_text("")),
    };
    let db = ctx.env.d1("DB")?;
    let mut rows: Vec<Row> = db
        .prepare(PAGE_SQL)
        .bind(&[after_s, after_i, d1_int(limit + 1)])?
        .all()
        .await?
        .results()?;
    let more = rows.len() as i64 > limit;
    rows.truncate(limit as usize);
    let next = if more {
        rows.last().map(|r| {
            crate::page_cursor::encode(&Cursor {
                s: r.storage(),
                i: r.id.clone(),
            })
        })
    } else {
        None
    };
    let head = db.prepare(HEAD_SQL).first::<Head>(None).await?;
    let (total, owner_cap) = head.map(|h| (h.total, h.owner_cap)).unwrap_or((0, None));
    Response::from_json(&serde_json::json!({
        "members": rows.iter().map(Row::json).collect::<Vec<_>>(),
        "next": next,
        "total": total,
        "ceiling_bytes": crate::quota::effective_user_cap(owner_cap),
        "owner_ceiling": owner_cap.is_some(),
    }))
}

/// `GET /admin/usage/members/:id`.
pub async fn one(req: Request, ctx: RouteContext<()>) -> Result<Response> {
    if let Err(resp) = gate(&req, &ctx.env).await {
        return Ok(resp);
    }
    let Some(id) = ctx
        .param("id")
        .filter(|id| !id.is_empty() && id.len() <= 128)
        .cloned()
    else {
        return json_err(400, "bad_request");
    };
    let db = ctx.env.d1("DB")?;
    let Some(row) = db
        .prepare(ONE_SQL)
        .bind(&[d1_text(&id)])?
        .first::<Row>(None)
        .await?
    else {
        return json_err(404, "not_found");
    };
    let mut member = row.json();
    // What the member's own inbox counted against their TURN share — a read, nothing recorded.
    member["turn_credentials"] = serde_json::json!(
        crate::user_limit::read_held(&ctx.env, &id, &crate::turn::user_bucket(&id)).await
    );
    let own = crate::turn::status(&ctx.env).await.mode == "own";
    member["turn_share"] = serde_json::json!(crate::turn::user_monthly_cap(&ctx.env, own));
    member["turn_window_days"] = serde_json::json!(crate::turn::USER_WINDOW / 86_400);
    Response::from_json(&serde_json::json!({ "member": member }))
}

#[cfg(test)]
#[path = "member_usage_tests.rs"]
mod tests;
