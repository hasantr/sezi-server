//! The OWNER's switch for AI on this server's content (`crate::ai_policy`, which says what the
//! relay can and cannot do about it).
//!
//! - **GET /admin/ai-policy** — `{"ai_policy":"allowed"|"forbidden"}`, owner or admin.
//! - **PUT /admin/ai-policy** `{"ai_policy":"allowed"|"forbidden"}` — owner only; `400
//!   ai-policy/bad-policy` for any other word. Answers the same body.
//!
//! Every member reads the word on `/capabilities` (`ai_policy`).

use crate::ai_policy::{self as policy, BAD_POLICY, KEY, WRITE_SQL};
use crate::auth::middleware::{require_active_auth, require_admin, require_owner};
use crate::d1util::{d1_int, d1_text};
use crate::respond::json_err;
use worker::*;

async fn answer(db: &D1Database) -> Result<Response> {
    Response::from_json(&serde_json::json!({ "ai_policy": policy::read(db).await }))
}

pub async fn get_ai_policy(req: Request, ctx: RouteContext<()>) -> Result<Response> {
    let user_id = match require_active_auth(&req, &ctx.env).await {
        Ok(a) => a.user_id,
        Err(resp) => return Ok(resp),
    };
    if let Err(resp) = require_admin(&user_id, &ctx.env).await {
        return Ok(resp);
    }
    answer(&ctx.env.d1("DB")?).await
}

pub async fn set_ai_policy(mut req: Request, ctx: RouteContext<()>) -> Result<Response> {
    let user_id = match require_active_auth(&req, &ctx.env).await {
        Ok(a) => a.user_id,
        Err(resp) => return Ok(resp),
    };
    if let Err(resp) = require_owner(&user_id, &ctx.env).await {
        return Ok(resp);
    }
    let body: serde_json::Value = req.json().await.unwrap_or_default();
    let word = match body.get("ai_policy").and_then(|w| w.as_str()).and_then(policy::parse_write) {
        Some(w) => w,
        None => return json_err(400, BAD_POLICY),
    };
    let db = ctx.env.d1("DB")?;
    db.prepare(WRITE_SQL)
        .bind(&[d1_text(KEY), d1_text(word), d1_int(crate::utils::now_secs() as i64)])?
        .run()
        .await?;
    answer(&db).await
}
