//! Upload storage quota ENFORCEMENT at the doors that take a member's bytes: the SERVER total
//! (`server_settings.max_storage_bytes` against the `server_stats` counter) and, through the
//! storage ledger (`ledger.rs`), the MEMBER's ceiling across every class.
//!
//! **FAIL-OPEN discipline** for this pre-check: if a cap or a usage CANNOT be read (DB error,
//! missing row, migration not applied) nothing is refused here. A NULL server cap means unlimited.
//! The member's ceiling is never unlimited (the ledger's default applies when the owner set none),
//! and it is held atomically by the door's own row INSERT (`ledger::fits_sql!`), which does not
//! fail open. The server stays DUMB and E2E-blind: only sizes are counted, never content.

use crate::ledger::{Class, Refusal};
use serde::Deserialize;
use worker::*;

/// A member's ceiling when the owner set none (the ledger's default, every class together).
pub const DEFAULT_USER_STORAGE_BYTES: i64 = crate::ledger::DEFAULT_MEMBER_BYTES;

/// The ceiling in force for every member who has none of their own: the owner's
/// `max_user_storage_bytes`, else the default. What `/capabilities` announces.
pub fn effective_user_cap(owner: Option<i64>) -> i64 {
    owner.unwrap_or(DEFAULT_USER_STORAGE_BYTES)
}

/// The server's cap and usage. No binds. The usage is read only when the cap is set.
pub(crate) const CHECK_SERVER_SQL: &str = "SELECT s.max_storage_bytes AS max_storage_bytes, \
     CASE WHEN s.max_storage_bytes IS NULL THEN 0 ELSE \
       COALESCE((SELECT media_bytes FROM server_stats WHERE id = 1), 0) END AS server_used \
     FROM server_settings s WHERE s.id = 1 LIMIT 1";

/// The server half of an upload decision — PURE. A `None` cap means unlimited; an exact fit is
/// allowed (`>`, not `>=`).
pub fn server_full(server_used: i64, size: i64, max_server: Option<i64>) -> bool {
    max_server.is_some_and(|cap| server_used.saturating_add(size) > cap)
}

/// Why an upload was refused before its body was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// The server's total is full.
    Server,
    /// The member's ceiling (or its apps part) is.
    Member(Refusal),
}

impl Refused {
    /// `429 {"error":"quota_exceeded","scope":"server_storage"}`, or the ledger's member refusal.
    pub fn response(&self) -> Result<Response> {
        match self {
            Refused::Server => Ok(Response::from_json(&serde_json::json!({
                "error": "quota_exceeded",
                "scope": "server_storage",
            }))?
            .with_status(429)),
            Refused::Member(r) => r.response(),
        }
    }
}

#[derive(Deserialize)]
struct ServerRow {
    max_storage_bytes: Option<i64>,
    server_used: i64,
}

/// Pre-upload check: the server total first, then the member's ceiling for a charge of `size`
/// bytes of `class`. Fail-open on a read error.
pub async fn check_upload(db: &D1Database, uploader_id: &str, class: Class, size: i64) -> Option<Refused> {
    let server = match db.prepare(CHECK_SERVER_SQL).first::<ServerRow>(None).await {
        Ok(Some(row)) => server_full(row.server_used, size, row.max_storage_bytes),
        _ => false,
    };
    if server {
        return Some(Refused::Server);
    }
    crate::ledger::refusal(db, uploader_id, class, size).await.map(Refused::Member)
}

#[cfg(test)]
mod tests {
    use super::server_full;

    #[test]
    fn under_the_cap_is_allowed() {
        assert!(!server_full(100, 10, Some(200)));
    }

    #[test]
    fn a_server_overage_is_rejected() {
        assert!(server_full(195, 10, Some(200)));
    }

    #[test]
    fn a_null_cap_is_unlimited() {
        assert!(!server_full(1 << 52, 1 << 40, None));
    }

    #[test]
    fn exactly_at_the_limit_still_fits() {
        assert!(!server_full(190, 10, Some(200)));
        assert!(server_full(i64::MAX - 1, 2, Some(i64::MAX - 1)), "no overflow past the top");
    }
}
