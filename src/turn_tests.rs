//! The TURN budget against the real schema (audit 2026-12-05): the month is reserved in one
//! statement before Cloudflare is asked, never past its cap, and handed back when nothing minted.

use super::*;
use rusqlite::params;

fn reserve(db: &rusqlite::Connection, month: &str, cap: i64) -> bool {
    db.query_row(SQL_RESERVE_ISSUE, params![month, cap], |r| r.get::<_, i64>(0)).is_ok()
}

fn issued(db: &rusqlite::Connection, month: &str) -> i64 {
    db.query_row("SELECT issued FROM turn_usage WHERE month = ?", params![month], |r| r.get(0)).unwrap()
}

#[test]
fn the_month_is_reserved_up_to_its_cap_and_no_further() {
    let db = crate::test_schema::full_schema();
    for _ in 0..3 {
        assert!(reserve(&db, "2026-12", 3));
    }
    assert!(!reserve(&db, "2026-12", 3), "the fourth finds the month full");
    assert!(!reserve(&db, "2026-12", 3));
    assert_eq!(issued(&db, "2026-12"), 3, "a refused reservation counts nothing");
    assert!(reserve(&db, "2027-01", 3), "a new month starts over");

    db.execute(SQL_RELEASE_ISSUE, params!["2026-12"]).unwrap();
    assert_eq!(issued(&db, "2026-12"), 2, "a credential Cloudflare did not mint is handed back");
    assert!(reserve(&db, "2026-12", 3));
    db.execute("UPDATE turn_usage SET issued = 0 WHERE month = '2027-01'", []).unwrap();
    db.execute(SQL_RELEASE_ISSUE, params!["2027-01"]).unwrap();
    assert_eq!(issued(&db, "2027-01"), 0, "never below zero");
}

/// The order is the bound: the share and the month are both taken before the fetch, the month is
/// handed back on every way the fetch can fail, and nothing counts after it.
#[test]
fn both_guards_come_before_cloudflare_and_a_failed_mint_hands_back() {
    let src = include_str!("turn.rs");
    let start = src.find("pub async fn credentials(").unwrap();
    let body = &src[start..start + src[start..].find("\n}\n").unwrap()];
    let fetch = body.find("mint(").expect("the Cloudflare call");
    for gate in ["user_limit::admit(", "reserve_issue("] {
        assert!(body.find(gate).unwrap_or_else(|| panic!("{gate} missing")) < fetch, "{gate} after Cloudflare");
    }
    assert_eq!(body.matches("release_issue(").count(), 2, "an error status and a failed fetch both hand back");
    assert!(!body.contains("ratelimit::"), "the share is exact, never the KV brake that fails open");
    assert!(!src.contains("issued = issued + 1\""), "no count after the fetch");
}

/// The owner's own server is signed here and answered before Cloudflare is named, after the
/// member's share; its month is counted but never capped by Cloudflare's bill.
#[test]
fn the_own_server_is_signed_here_after_the_share() {
    let src = include_str!("turn.rs");
    let start = src.find("pub async fn credentials(").unwrap();
    let body = &src[start..start + src[start..].find("\n}\n").unwrap()];
    let own = body.find("turn_own::credential(").expect("the own server's credential");
    assert!(body.find("user_limit::admit(").unwrap() < own, "the share is paid first");
    assert!(own < body.find("mint(").unwrap(), "no Cloudflare call on the way");
    assert!(body.contains("reserve_issue(&db, &month, OWN_MONTH_COUNT_CEILING)"));
}
