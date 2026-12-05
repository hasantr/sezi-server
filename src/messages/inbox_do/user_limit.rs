//! This inbox's half of a member's exact limits (`crate::user_limit`): its table, the
//! synchronous count a socket send asks directly, and `POST /limit` for an HTTP route.

use super::UserInbox;
use crate::user_limit::{self, Bind, Check, Gate, LimitBody, LimitDb, Slot};
use wasm_bindgen::JsValue;
use worker::*;

/// This inbox's SQLite.
struct DoLimitDb(SqlStorage);

fn js(binds: &[Bind<'_>]) -> Vec<JsValue> {
    binds
        .iter()
        .map(|b| match b {
            Bind::T(s) => JsValue::from_str(s),
            Bind::I(n) => JsValue::from_f64(*n as f64),
        })
        .collect()
}

fn int(v: Option<&serde_json::Value>) -> Option<i64> {
    let v = v?;
    v.as_i64().or_else(|| v.as_f64().map(|f| f as i64))
}

impl LimitDb for DoLimitDb {
    fn run(&self, sql: &str, binds: &[Bind<'_>]) -> bool {
        match self.0.exec_raw(sql, Some(js(binds))) {
            Ok(_) => true,
            Err(e) => {
                console_log!("user_limit: write failed: {e:?}");
                false
            }
        }
    }

    fn slots(&self, bucket: &str) -> Option<Vec<Slot>> {
        let rows: Vec<serde_json::Map<String, serde_json::Value>> = self
            .0
            .exec_raw(user_limit::SLOTS_SQL, Some(js(&[Bind::T(bucket)])))
            .ok()?
            .to_array()
            .ok()?;
        rows.iter()
            .map(|r| Some((int(r.get("slot"))?, int(r.get("hits"))?, int(r.get("until_s"))?)))
            .collect()
    }
}

impl UserInbox {
    /// Count `checks` against this inbox's owner, now. The table is made by `ensure_init`.
    pub(crate) fn limit_take(&self, checks: &[Check]) -> Gate {
        let db = DoLimitDb(self.state.storage().sql());
        user_limit::take(&db, checks, crate::utils::now_secs() as i64)
    }

    /// `POST /limit {checks}` → `{ok}` / `{ok: false, retry_after_s}` / `{ok: false, unavailable}`.
    pub(super) async fn limit_route(&self, mut req: Request) -> Result<Response> {
        let gate = match req.json::<LimitBody>().await {
            Ok(body) => self.limit_take(&body.checks),
            Err(_) => Gate::Unavailable,
        };
        Response::from_json(&user_limit::answer(gate))
    }

    /// `POST /limit/held {bucket}` → `{held}` (hits in force) or `{held: null}`. A read only.
    pub(super) async fn limit_held_route(&self, mut req: Request) -> Result<Response> {
        let held = match req.json::<user_limit::HeldBody>().await {
            Ok(body) if !body.bucket.is_empty() && body.bucket.len() <= user_limit::MAX_KEY_LEN => {
                let db = DoLimitDb(self.state.storage().sql());
                user_limit::held(&db, &body.bucket, crate::utils::now_secs() as i64)
            }
            _ => None,
        };
        Response::from_json(&serde_json::json!({ "held": held }))
    }
}
