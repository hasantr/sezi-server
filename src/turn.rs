//! TURN credential issuing plus a budget guard — what makes calls work over the internet.
//!
//! Calls are P2P by default (direct over LAN/WiFi). Once the two ends are on different
//! networks and NAT gets in the way, media is relayed through **CF Realtime TURN**. A CF
//! Worker cannot BE a TURN server itself — it has no raw UDP — but CF offers a managed TURN
//! service (`turn.cloudflare.com`). All the worker does here is **issue short-lived TURN
//! credentials** by calling the CF TURN API; the main API token never reaches the client.
//!
//! **Budget guard, two layers:** CF has no hard spending cap, so to avoid a surprise bill the
//! worker keeps a monthly counter of issued credentials (`turn_usage`). Once `TURN_MONTHLY_CAP`
//! is exceeded it issues nothing (`capped`), the client falls back to direct/STUN, and the CF
//! bill stops there. If the credentials are unset, TURN is simply `disabled`.
//!
//! That counter is server-WIDE, which bounds the bill but says nothing about who spends it: one
//! account could exhaust the month for everyone. So a second, per-user guard sits beside it
//! (`TURN_USER_MONTHLY_CAP`, a 30-day window on the exact limiter in the member's own inbox,
//! `user_limit.rs`). Both are real bounds since 2026-12-05: the month's credential is reserved in
//! one statement BEFORE Cloudflare is asked and handed back if it does not mint, and the share no
//! longer rides a KV window that failed open.
//!
//! **Where the credentials come from (the push/config.rs chain, verbatim):** per key, env FIRST and D1
//! `server_config` second, so an env-set value keeps the production path unchanged while an owner
//! with no shell can paste the pair into the Sezi app instead (`PATCH /admin/turn-config`).
//! Requiring `wrangler secret put` would put calls behind SSH access to a box, which an ordinary
//! self-hoster does not have.
//!
//! **Two sources** (2026-12-05): Cloudflare's managed TURN (above), or the owner's OWN coturn
//! (`turn_own.rs`), whose credentials this relay signs itself with the shared secret — no request
//! leaves the relay. `turn_mode` (env `TURN_MODE`, then `server_config`) says which; with none, the
//! configured pair decides, Cloudflare first, so a relay from before keeps what it did. Either way
//! the app gets today's `iceServers` array, so every app already out works unchanged.
//!
//! **Which caps hold for `own`.** The monthly ceiling (`TURN_MONTHLY_CAP`) exists for Cloudflare's
//! bill, and an own server sends none, so `own` counts the month (the owner's report) without
//! capping it; its bandwidth is bounded where it is spent — coturn's `user-quota`, `total-quota`
//! and `max-bps`, which `install-turn.sh` sets. The per-member share stays for both: minting is
//! free here, but a credential is six hours of relay for whoever holds it, and one member must not
//! be able to hand out an endless supply of them. For `own` it is not clamped to the monthly cap.

use crate::auth::middleware::require_active_auth;
use crate::respond::json_err;
use crate::turn_own::{self, TurnMode};
use crate::utils::now_secs;
use serde::Deserialize;
use wasm_bindgen::JsValue;
use worker::*;

/// TURN credential TTL in seconds: long enough (6 hours) to cover an entire call, short
/// enough to bound the window if one leaks.
const TURN_TTL_SECS: u32 = 21_600;

/// Default monthly ceiling on issued credentials; env `TURN_MONTHLY_CAP` overrides it.
/// More than ample for personal use — this is a backstop against runaway usage and abuse.
/// One credential is roughly one call, and relayed audio costs ~30 MB per hour, so 5000
/// credentials is a very low-risk bound.
const DEFAULT_MONTHLY_CAP: i64 = 5_000;

/// Default PER-USER ceiling; env `TURN_USER_MONTHLY_CAP` overrides it, and it is additionally
/// clamped to the server-wide cap so it can never be the looser of the two.
///
/// `DEFAULT_MONTHLY_CAP` is server-wide and nothing divided it up, so one account could spend the
/// whole month's budget by itself and every other member's calls would answer `capped` for the
/// rest of the month. A shared budget with no per-member share is a denial of service any single
/// member can perform, deliberately or by leaving a client in a retry loop.
///
/// 500 is a tenth of the server default — roughly 16 credentials a day, where one credential is
/// about one call and its TTL is 6 hours. Far above personal use, far below "one person drains
/// everybody".
const DEFAULT_USER_MONTHLY_CAP: i64 = 500;

/// Window for the per-user counter: 30 days, as a SLIDING window rather than the calendar month
/// the server-wide counter uses. They differ deliberately — the server-wide counter exists to stop
/// a billing period running away and is therefore aligned to the bill, while the per-user one
/// exists to stop a single member monopolising the budget, which a sliding window does better
/// (a calendar window would let one account spend twice its share across a month boundary).
const USER_WINDOW_SECS: u64 = 30 * 24 * 60 * 60;

/// The month's count for the owner's own server, which is counted for the report and never capped:
/// a figure no server reaches, so the reserving statement always counts.
const OWN_MONTH_COUNT_CEILING: i64 = 1_000_000_000;

#[derive(Deserialize)]
struct CfIceResponse {
    #[serde(rename = "iceServers")]
    ice_servers: serde_json::Value,
}

#[derive(Deserialize)]
struct UsageRow {
    issued: i64,
}

/// Trim, and treat an all-whitespace value as absent — a pasted field that looks empty must not
/// count as configured.
fn normalize(v: String) -> Option<String> {
    let t = v.trim();
    (!t.is_empty()).then(|| t.to_string())
}

/// One `server_config` row, or None. Mirrors `push/config.rs`'s reader; kept local rather than shared
/// so neither module's read chain can be changed from under the other.
async fn read_db_config(db: &D1Database, key: &str) -> Option<String> {
    #[derive(Deserialize)]
    struct Row {
        value: String,
    }
    let row: Option<Row> = db
        .prepare("SELECT value FROM server_config WHERE key = ? LIMIT 1")
        .bind(&[crate::d1util::d1_text(key)])
        .ok()?
        .first(None)
        .await
        .ok()?;
    normalize(row?.value)
}

/// The CF TURN key id: env secret FIRST (the existing production path), then the D1 row the owner
/// entered from the app.
async fn resolve_key_id(env: &Env, db: &D1Database) -> Option<String> {
    if let Some(v) = crate::utils::env_text(env, "TURN_KEY_ID").and_then(normalize) {
        return Some(v);
    }
    read_db_config(db, "turn_key_id").await
}

/// The CF TURN API token: env secret FIRST, then D1. This is the strong half of the pair — it can
/// mint credentials — which is why writing it is owner-only and no endpoint ever returns it.
async fn resolve_api_token(env: &Env, db: &D1Database) -> Option<String> {
    if let Some(v) = crate::utils::env_text(env, "TURN_API_TOKEN").and_then(normalize) {
        return Some(v);
    }
    read_db_config(db, "turn_api_token").await
}

/// One key of the own-TURN pair, or the mode: env FIRST, then the owner's D1 row.
async fn env_or_db(env: &Env, db: &D1Database, env_key: &str, db_key: &str) -> Option<String> {
    if let Some(v) = crate::utils::env_text(env, env_key).and_then(normalize) {
        return Some(v);
    }
    read_db_config(db, db_key).await
}

/// What the relay can hand a call, read once per request.
struct Setup {
    mode: TurnMode,
    cf: Option<(String, String)>,
    own: Option<OwnTurn>,
}

/// The owner's own TURN server: its addresses and the shared secret that signs for it.
struct OwnTurn {
    urls: Vec<String>,
    secret: String,
}

async fn read_setup(env: &Env, db: &D1Database) -> Setup {
    let cf = match (resolve_key_id(env, db).await, resolve_api_token(env, db).await) {
        (Some(k), Some(t)) => Some((k, t)),
        _ => None,
    };
    let urls = env_or_db(env, db, "TURN_OWN_URLS", "turn_own_urls")
        .await
        .and_then(|raw| turn_own::parse_urls(&raw));
    let secret = env_or_db(env, db, "TURN_OWN_SECRET", "turn_own_secret")
        .await
        .filter(|s| turn_own::secret_ok(s));
    let own = match (urls, secret) {
        (Some(urls), Some(secret)) => Some(OwnTurn { urls, secret }),
        _ => None,
    };
    let explicit = env_or_db(env, db, "TURN_MODE", "turn_mode")
        .await
        .and_then(|w| TurnMode::parse(&w));
    Setup { mode: turn_own::pick_mode(explicit, cf.is_some(), own.is_some()), cf, own }
}

impl Setup {
    /// Can a credential be issued from the source in force?
    fn configured(&self) -> bool {
        match self.mode {
            TurnMode::Cloudflare => self.cf.is_some(),
            TurnMode::Own => self.own.is_some(),
            TurnMode::Off => false,
        }
    }
}

/// What `/admin/stats` and `PATCH /admin/turn-config` say of TURN: the source in force, whether a
/// credential can be issued from it, and the own server's ADDRESSES (handed to every member in
/// each credential anyway, so not a secret). Never the token or the shared secret.
pub(crate) struct TurnStatus {
    pub mode: &'static str,
    pub configured: bool,
    pub own_urls: Vec<String>,
}

/// [`TurnStatus`], failing open to "off, not configured" (no D1 binding), because stats must not
/// 500.
pub(crate) async fn status(env: &Env) -> TurnStatus {
    let Ok(db) = env.d1("DB") else {
        return TurnStatus { mode: TurnMode::Off.as_str(), configured: false, own_urls: Vec::new() };
    };
    let setup = read_setup(env, &db).await;
    TurnStatus {
        mode: setup.mode.as_str(),
        configured: setup.configured(),
        own_urls: setup.own.map(|o| o.urls).unwrap_or_default(),
    }
}

/// `POST /turn/credentials` — issue a short-lived CF TURN credential to an authenticated
/// user, which the client adds to its ICE config. Auth is mandatory: registered users only.
/// Response: `{iceServers:[...], ttl}` · disabled: `{iceServers:[], disabled:true}` · over
/// the cap: `{iceServers:[], capped:true}`. Even on failure the client is unharmed, because
/// an empty list simply means falling back to direct/STUN.
pub async fn credentials(req: Request, ctx: RouteContext<()>) -> Result<Response> {
    let env = &ctx.env;

    // 1. Auth — only a registered user may obtain a credential, and only for their own call.
    let caller = match require_active_auth(&req, env).await {
        Ok(auth) => auth.user_id,
        Err(resp) => return Ok(resp),
    };

    // 2. Are the credentials set (env secret, or the D1 row the owner entered from the app)? If
    //    not, TURN is disabled gracefully and the client uses STUN — a call on the same network
    //    still works, which is why an unconfigured server is not a broken one.
    let db = env.d1("DB")?;
    let setup = read_setup(env, &db).await;
    if !setup.configured() {
        return Response::from_json(&serde_json::json!({
            "iceServers": [],
            "disabled": true,
        }));
    }
    let own = setup.mode == TurnMode::Own;

    // 3. This caller's SHARE of the budget, on the exact limiter in their own inbox (audit
    //    2026-12-05: it was a KV window that failed open and raced). Answered with the same
    //    `capped` shape as the server-wide guard, so a client needs no new branch: an empty
    //    `iceServers` means fall back to direct/STUN. `user_capped` tells "you are out" from "the
    //    server is out". Counted at ATTEMPT: a caller retrying against a broken TURN config is
    //    braked too. A limiter that cannot answer refuses (503); the app's TURN fetch is
    //    best-effort, so the call goes on over STUN.
    let user_cap = user_monthly_cap(env, own);
    if user_cap > 0 {
        let share = crate::user_limit::Check::new(
            user_bucket(&caller),
            user_cap as u64,
            USER_WINDOW_SECS,
        );
        match crate::user_limit::admit(env, &caller, &[share]).await {
            crate::user_limit::Gate::Allowed => {}
            crate::user_limit::Gate::Refused { .. } => {
                return Response::from_json(&serde_json::json!({
                    "iceServers": [],
                    "capped": true,
                    "user_capped": true,
                }));
            }
            crate::user_limit::Gate::Unavailable => return json_err(503, "limit_unavailable"),
        }
    }

    // 4. Budget guard — the monthly ceiling, RESERVED before Cloudflare is asked: one statement
    //    adds this credential only while the month is under the cap, so concurrent requests can
    //    never all read "under" and all mint (the read-then-count-after-success it replaced could
    //    overshoot by every request in flight). Fails CLOSED: this is the operator's wallet, and
    //    a D1 that cannot count issues nothing (the client falls back to STUN).
    let month = current_month_utc();
    if let Some(o) = setup.own.as_ref().filter(|_| own) {
        // The owner's own server: no bill to guard, so the month is counted (the owner's report)
        // and never capped; signed here, nothing asked of anyone. A count that fails costs the
        // report one line, not the call.
        if let Err(e) = reserve_issue(&db, &month, OWN_MONTH_COUNT_CEILING).await {
            console_error!("turn: the own server's month could not be counted: {e}");
        }
        let expiry = now_secs() + TURN_TTL_SECS as u64;
        let (username, credential) = turn_own::credential(&o.secret, &caller, expiry);
        return Response::from_json(&serde_json::json!({
            "iceServers": turn_own::ice_servers(&o.urls, &username, &credential),
            "ttl": TURN_TTL_SECS,
        }));
    }
    let Some((key_id, api_token)) = setup.cf.as_ref() else {
        return Response::from_json(&serde_json::json!({ "iceServers": [], "disabled": true }));
    };
    let cap = monthly_cap(env);
    match reserve_issue(&db, &month, cap).await {
        Ok(true) => {}
        Ok(false) => {
            return Response::from_json(&serde_json::json!({
                "iceServers": [],
                "capped": true,
            }));
        }
        Err(e) => {
            console_error!("turn: the month's counter could not be reserved: {e}");
            return json_err(503, "turn_unavailable");
        }
    }

    // 5. Ask the CF TURN API to mint a short-lived credential. Whatever fails from here hands the
    //    reservation back, so a broken TURN config does not eat the month.
    match mint(key_id, api_token).await {
        Ok(Some(ice_servers)) => Response::from_json(&serde_json::json!({
            "iceServers": ice_servers,
            "ttl": TURN_TTL_SECS,
        })),
        Ok(None) => {
            release_issue(&db, &month).await;
            json_err(502, "turn_upstream_error")
        }
        Err(e) => {
            release_issue(&db, &month).await;
            Err(e)
        }
    }
}

/// Count one credential into `month` only while it is under `cap`. Bind: month, cap.
pub(crate) const SQL_RESERVE_ISSUE: &str = "INSERT INTO turn_usage (month, issued) VALUES (?1, 1) \
     ON CONFLICT(month) DO UPDATE SET issued = issued + 1 WHERE issued < ?2 RETURNING issued";
/// Hand a reservation back after Cloudflare did not mint. Bind: month.
pub(crate) const SQL_RELEASE_ISSUE: &str =
    "UPDATE turn_usage SET issued = issued - 1 WHERE month = ?1 AND issued > 0";

/// Reserve one credential of the month; `false` when the month is full (or the cap is none).
async fn reserve_issue(db: &D1Database, month: &str, cap: i64) -> Result<bool> {
    if cap <= 0 {
        return Ok(false);
    }
    let row = db
        .prepare(SQL_RESERVE_ISSUE)
        .bind(&[JsValue::from_str(month), JsValue::from_f64(cap as f64)])?
        .first::<UsageRow>(None)
        .await?;
    Ok(row.is_some_and(|r| r.issued <= cap))
}

/// Release a reservation. Best-effort: if it fails the month over-counts by one, which errs toward
/// the operator's bill and is the accepted direction.
async fn release_issue(db: &D1Database, month: &str) {
    if let Ok(stmt) = db.prepare(SQL_RELEASE_ISSUE).bind(&[JsValue::from_str(month)]) {
        if let Err(e) = stmt.run().await {
            console_error!("turn: a reservation could not be released (the month over-counts by one): {e}");
        }
    }
}

/// Ask Cloudflare for the ICE servers: `None` when it answered with an error status.
async fn mint(key_id: &str, api_token: &str) -> Result<Option<serde_json::Value>> {
    let url = format!(
        "https://rtc.live.cloudflare.com/v1/turn/keys/{}/credentials/generate-ice-servers",
        key_id
    );
    let mut init = RequestInit::new();
    init.with_method(Method::Post);
    init.with_body(Some(
        serde_json::json!({ "ttl": TURN_TTL_SECS })
            .to_string()
            .into(),
    ));
    let headers = Headers::new();
    headers.set("authorization", &format!("Bearer {}", api_token))?;
    headers.set("content-type", "application/json")?;
    init.with_headers(headers);
    let cf_req = Request::new_with_init(&url, &init)?;
    let mut cf_resp = Fetch::Request(cf_req).send().await?;
    if cf_resp.status_code() >= 300 {
        return Ok(None);
    }
    let parsed: CfIceResponse = cf_resp.json().await?;
    Ok(Some(parsed.ice_servers))
}

/// The monthly TURN credential ceiling: env `TURN_MONTHLY_CAP`, falling back to
/// `DEFAULT_MONTHLY_CAP` when absent or unparseable. `pub(crate)` so that the budget guard
/// (`credentials` above) and the /admin/stats report read the SAME ceiling — what is
/// advertised matches what is enforced, as with retention.
pub(crate) fn monthly_cap(env: &Env) -> i64 {
    crate::utils::env_text(env, "TURN_MONTHLY_CAP")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(DEFAULT_MONTHLY_CAP)
}

/// The PER-USER monthly ceiling: env `TURN_USER_MONTHLY_CAP`, falling back to
/// `DEFAULT_USER_MONTHLY_CAP`, then clamped to the server-wide `monthly_cap` — a per-user share
/// larger than the whole budget is not a share, and an operator who lowers the server cap should
/// not have to remember to lower this one too. `0` (or a negative value) disables the per-user
/// guard, which is the escape hatch for an operator who wants only the server-wide bound.
///
/// For the owner's own server (`own`) there is no server-wide cap to clamp to: the share stands
/// as configured.
pub(crate) fn user_monthly_cap(env: &Env, own: bool) -> i64 {
    let configured = crate::utils::env_text(env, "TURN_USER_MONTHLY_CAP")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(DEFAULT_USER_MONTHLY_CAP);
    if configured <= 0 {
        return 0;
    }
    if own {
        return configured;
    }
    configured.min(monthly_cap(env))
}

/// The bucket a member's credentials are counted in (the exact limiter in their own inbox); read
/// back for the owner's per-member usage (`admin/member_usage.rs`).
pub(crate) fn user_bucket(user_id: &str) -> String {
    format!("turn:issue:{user_id}")
}

/// The share's window, for the same read.
pub(crate) const USER_WINDOW: u64 = USER_WINDOW_SECS;

/// Epoch seconds → "YYYY-MM" in UTC, via Howard Hinnant's civil-from-days algorithm so we
/// need no chrono dependency. This is the budget window key, aligned to the calendar month.
/// `pub(crate)` so /admin/stats reads this month's `turn_usage.issued` row with the SAME
/// key — whoever writes the counter and whoever reports it agree on the window.
pub(crate) fn current_month_utc() -> String {
    let secs = now_secs() as i64;
    let days = secs.div_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}", y, m)
}

#[cfg(test)]
#[path = "turn_tests.rs"]
mod tests;
