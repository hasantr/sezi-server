//! A member's own limits, counted EXACTLY in their own inbox Durable Object (audit 2026-12-05).
//!
//! `ratelimit.rs` counts in KV, which cannot bound anything: a read-then-put that parallel
//! requests all pass, a binding that may be absent, and on Cloudflare's free plan 1,000 puts a day
//! for the whole server, after which every limit there fails open. That is acceptable for a brake
//! on a read; it is not for the limits that keep one member from filling another's inbox, running
//! up the owner's bill (TURN, the SFU, the store) or exhausting a peer's one-time keys. Those are
//! counted here instead, the way a bot's sends already are (`inbox_do/bot/send_guard.rs`):
//!
//! - in the member's `UserInbox`, one single-threaded object with its own synchronous SQLite, so
//!   the count and the hit it takes are one block with no `await` between them — exact, and the
//!   same on Cloudflare and on bare workerd;
//! - a socket send runs inside that object already and asks it directly
//!   (`UserInbox::limit_take`); an HTTP route makes ONE call to it ([`admit`], `POST /limit`),
//!   with every bucket the request pays in one all-or-nothing check;
//! - it FAILS CLOSED: an inbox that cannot be reached answers [`Gate::Unavailable`], which the
//!   routes turn into a `503` the apps already retry. A limit that disappears with its storage is
//!   the hole this file closes.
//!
//! KV stays, as the optional brake it always was, only for limits that bound nobody else's cost
//! (a download's pace, an admin's resets); none of the buckets moved here is also counted there.
//!
//! **The window.** Hits are kept per [`SLOTS`]th of the window (one row per bucket and slot,
//! `WITHOUT ROWID`, so a hit is one row written), and a slot's hits count until its END plus the
//! window: a hit counts for at least the window and at most one slot longer — never shorter, so
//! the limit is never looser than stated.

use serde::{Deserialize, Serialize};
use worker::*;

/// Slots per window.
pub(crate) const SLOTS: u64 = 10;
/// The most buckets one check may name, and the longest key — a guard on the route, not a limit
/// anybody meets.
pub(crate) const MAX_CHECKS: usize = 8;
pub(crate) const MAX_KEY_LEN: usize = 200;

/// The inbox's table. Created with the inbox's other tables (`inbox_do::ensure_init`).
pub(crate) const TABLE_SQL: &str = "CREATE TABLE IF NOT EXISTS user_limit (
    bucket TEXT NOT NULL, slot INTEGER NOT NULL, hits INTEGER NOT NULL, until_s INTEGER NOT NULL,
    PRIMARY KEY (bucket, slot)) WITHOUT ROWID";
/// Bind: now. Every bucket's spent slots go at once; the table holds a handful of rows.
pub(crate) const PRUNE_SQL: &str = "DELETE FROM user_limit WHERE until_s <= ?";
/// Bind: bucket. Oldest first.
pub(crate) const SLOTS_SQL: &str =
    "SELECT slot, hits, until_s FROM user_limit WHERE bucket = ? ORDER BY slot";
/// Bind: bucket, slot, weight, until.
pub(crate) const HIT_SQL: &str = "INSERT INTO user_limit (bucket, slot, hits, until_s) VALUES (?, ?, ?, ?) \
     ON CONFLICT(bucket, slot) DO UPDATE SET hits = hits + excluded.hits";

/// One bucket a request pays in: at most `max` hits per `window_s`, this request costing `weight`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Check {
    pub key: String,
    pub max: u64,
    pub window_s: u64,
    #[serde(default = "one")]
    pub weight: u64,
}

fn one() -> u64 {
    1
}

impl Check {
    pub(crate) fn new(key: impl Into<String>, max: u64, window_s: u64) -> Self {
        Self { key: key.into(), max, window_s, weight: 1 }
    }

    pub(crate) fn weighted(key: impl Into<String>, max: u64, window_s: u64, weight: u64) -> Self {
        Self { key: key.into(), max, window_s, weight }
    }

    fn valid(&self) -> bool {
        !self.key.is_empty() && self.key.len() <= MAX_KEY_LEN && self.max > 0 && self.window_s > 0
    }

    fn width(&self) -> u64 {
        (self.window_s / SLOTS).max(1)
    }
}

/// What a check decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Gate {
    Allowed,
    /// Over a limit; `retry_after_s` is when enough of the fullest bucket will have left it.
    Refused { retry_after_s: u64 },
    /// The count could not be read or written. Never read as "allowed".
    Unavailable,
}

/// One stored slot: (slot, hits, until_s).
pub(crate) type Slot = (i64, i64, i64);

/// The three things a check asks of a SQLite connection: the inbox's `SqlStorage`, or rusqlite in
/// the tests (`user_limit_tests.rs`), so the tests run the real statements.
pub(crate) trait LimitDb {
    /// `false` when the statement failed.
    fn run(&self, sql: &str, binds: &[Bind<'_>]) -> bool;
    /// [`SLOTS_SQL`] for `bucket`; `None` when it failed.
    fn slots(&self, bucket: &str) -> Option<Vec<Slot>>;
}

/// One bind value.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Bind<'a> {
    T(&'a str),
    I(i64),
}

/// How long until `weight` more hits fit under `max`, given the bucket's live slots (oldest
/// first): until the slot whose leaving frees enough has left. At least one second; a weight that
/// can never fit waits out the whole window.
pub(crate) fn wait_s(slots: &[Slot], max: u64, weight: u64, window_s: u64, now_s: i64) -> u64 {
    let total: u64 = slots.iter().map(|s| s.1.max(0) as u64).sum();
    let must_leave = (total + weight).saturating_sub(max);
    if must_leave == 0 {
        return 1;
    }
    if weight > max {
        return window_s.max(1);
    }
    let mut freed = 0u64;
    for &(_, hits, until) in slots {
        freed += hits.max(0) as u64;
        if freed >= must_leave {
            return ((until - now_s).max(1)) as u64;
        }
    }
    window_s.max(1)
}

/// Count `checks` against the stored slots and, when every one fits, record them — all or none.
/// Synchronous: the caller holds the inbox, so nothing runs between the read and the write.
pub(crate) fn take<D: LimitDb>(db: &D, checks: &[Check], now_s: i64) -> Gate {
    if checks.is_empty() || checks.len() > MAX_CHECKS || !checks.iter().all(Check::valid) {
        return Gate::Unavailable;
    }
    if !db.run(PRUNE_SQL, &[Bind::I(now_s)]) {
        return Gate::Unavailable;
    }
    let mut wait = 0u64;
    for c in checks {
        let Some(slots) = db.slots(&c.key) else {
            return Gate::Unavailable;
        };
        let live: Vec<Slot> = slots.into_iter().filter(|s| s.2 > now_s).collect();
        let total: u64 = live.iter().map(|s| s.1.max(0) as u64).sum();
        if total + c.weight.max(1) > c.max {
            wait = wait.max(wait_s(&live, c.max, c.weight.max(1), c.window_s, now_s));
        }
    }
    if wait > 0 {
        return Gate::Refused { retry_after_s: wait };
    }
    for c in checks {
        let width = c.width() as i64;
        let slot = now_s.div_euclid(width);
        let until = (slot + 1) * width + c.window_s as i64;
        if !db.run(HIT_SQL, &[Bind::T(&c.key), Bind::I(slot), Bind::I(c.weight.max(1) as i64), Bind::I(until)]) {
            return Gate::Unavailable;
        }
    }
    Gate::Allowed
}

#[derive(Serialize, Deserialize)]
pub(crate) struct LimitBody {
    pub checks: Vec<Check>,
}

/// How many hits `bucket` holds now, counting only slots still in force — a READ, nothing
/// recorded. For the owner's per-member usage (`admin/member_usage.rs`), which reads back what a
/// limit already counts rather than tracking anything of its own. `None` when it cannot be read.
pub(crate) fn held<D: LimitDb>(db: &D, bucket: &str, now_s: i64) -> Option<u64> {
    let slots = db.slots(bucket)?;
    Some(slots.iter().filter(|s| s.2 > now_s).map(|s| s.1.max(0) as u64).sum())
}

/// `POST /limit/held {bucket}` asks this.
#[derive(Serialize, Deserialize)]
pub(crate) struct HeldBody {
    pub bucket: String,
}

/// Ask `user_id`'s own inbox how many hits `bucket` holds ([`held`]). `None` when it cannot say.
pub(crate) async fn read_held(env: &Env, user_id: &str, bucket: &str) -> Option<u64> {
    async fn ask(env: &Env, user_id: &str, bucket: &str) -> Result<Option<u64>> {
        let stub = env.durable_object("USER_INBOX")?.id_from_name(user_id)?.get_stub()?;
        let mut init = RequestInit::new();
        init.with_method(Method::Post);
        init.with_body(Some(serde_json::to_string(&HeldBody { bucket: bucket.to_string() })?.into()));
        let headers = Headers::new();
        headers.set("content-type", "application/json")?;
        init.with_headers(headers);
        let req = Request::new_with_init("https://do.sezgi/limit/held", &init)?;
        let mut resp = stub.fetch_with_request(req).await?;
        if resp.status_code() != 200 {
            return Ok(None);
        }
        Ok(resp.json::<serde_json::Value>().await?.get("held").and_then(|h| h.as_u64()))
    }
    if bucket.is_empty() || bucket.len() > MAX_KEY_LEN {
        return None;
    }
    ask(env, user_id, bucket).await.ok().flatten()
}

/// The inbox's answer to `POST /limit`.
pub(crate) fn answer(gate: Gate) -> serde_json::Value {
    match gate {
        Gate::Allowed => serde_json::json!({ "ok": true }),
        Gate::Refused { retry_after_s } => serde_json::json!({ "ok": false, "retry_after_s": retry_after_s }),
        Gate::Unavailable => serde_json::json!({ "ok": false, "unavailable": true }),
    }
}

fn read_answer(v: &serde_json::Value) -> Gate {
    match v.get("ok").and_then(|o| o.as_bool()) {
        Some(true) => Gate::Allowed,
        Some(false) => match v.get("retry_after_s").and_then(|r| r.as_u64()) {
            Some(r) => Gate::Refused { retry_after_s: r.max(1) },
            None => Gate::Unavailable,
        },
        None => Gate::Unavailable,
    }
}

/// Ask `user_id`'s own inbox to count `checks`. Every failure on the way is
/// [`Gate::Unavailable`], never an admission.
pub(crate) async fn admit(env: &Env, user_id: &str, checks: &[Check]) -> Gate {
    async fn ask(env: &Env, user_id: &str, checks: &[Check]) -> Result<Gate> {
        let stub = env.durable_object("USER_INBOX")?.id_from_name(user_id)?.get_stub()?;
        let body = serde_json::to_string(&LimitBody { checks: checks.to_vec() })?;
        let mut init = RequestInit::new();
        init.with_method(Method::Post);
        init.with_body(Some(body.into()));
        let headers = Headers::new();
        headers.set("content-type", "application/json")?;
        init.with_headers(headers);
        let req = Request::new_with_init("https://do.sezgi/limit", &init)?;
        let mut resp = stub.fetch_with_request(req).await?;
        if resp.status_code() != 200 {
            return Ok(Gate::Unavailable);
        }
        Ok(read_answer(&resp.json::<serde_json::Value>().await?))
    }
    match ask(env, user_id, checks).await {
        Ok(g) => g,
        Err(e) => {
            console_log!("user_limit: inbox unreachable -> refused (user={user_id}): {e:?}");
            Gate::Unavailable
        }
    }
}

/// [`admit`] for a route that answers `429 rate_limited` (with `Retry-After`) or `503
/// limit_unavailable`: `Err` is the response to return.
pub(crate) async fn admit_or_refuse(
    env: &Env,
    user_id: &str,
    checks: &[Check],
) -> std::result::Result<(), Response> {
    refusal(admit(env, user_id, checks).await)
}

/// The response for a gate that said no; `Ok` for one that said yes.
pub(crate) fn refusal(gate: Gate) -> std::result::Result<(), Response> {
    let resp = match gate {
        Gate::Allowed => return Ok(()),
        Gate::Refused { retry_after_s } => crate::respond::rate_limited(retry_after_s),
        Gate::Unavailable => crate::respond::json_err(503, "limit_unavailable"),
    };
    Err(resp.unwrap_or_else(|_| Response::empty().unwrap().with_status(503)))
}

#[cfg(test)]
#[path = "user_limit_tests.rs"]
pub(crate) mod tests;
