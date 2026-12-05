//! The SFU's SQL against the real D1 schema (`test_schema::full_schema`): every statement prepares,
//! the month and room counters add up, the warnings latch, a session is found and pruned.

use super::*;
use rusqlite::params;

fn db() -> rusqlite::Connection {
    crate::test_schema::full_schema()
}

#[test]
fn every_statement_prepares_on_the_real_schema() {
    let db = db();
    for sql in [
        SQL_GROUP_SETTINGS,
        SQL_USAGE,
        SQL_INSERT_SESSION,
        SQL_SESSION,
        SQL_CALL_SESSIONS,
        SQL_RETIRE_OLD,
        SQL_CALL_OTHERS,
        SQL_SET_FLOOR,
        SQL_ADD_USAGE,
        SQL_ADD_ROOM_USAGE,
        SQL_SET_WARNED,
        SQL_TOUCH_REPORT,
        SQL_USER_REPORTED_SINCE,
        SQL_PRUNE_SESSIONS,
        SQL_TOP_ROOMS,
        SQL_USER_SESSIONS_SINCE,
    ] {
        db.prepare(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
    }
}

#[test]
fn usage_adds_up_per_month_and_per_room_and_the_warnings_latch() {
    let db = db();
    db.execute(SQL_ADD_USAGE, params!["2026-10", 100]).unwrap();
    db.execute(SQL_ADD_USAGE, params!["2026-10", 50]).unwrap();
    db.execute(SQL_ADD_ROOM_USAGE, params!["2026-10", "r1", 100]).unwrap();
    db.execute(SQL_ADD_ROOM_USAGE, params!["2026-10", "r1", 50]).unwrap();
    db.execute(SQL_ADD_ROOM_USAGE, params!["2026-10", "r2", 7]).unwrap();
    let (bytes, w80, w100): (i64, i64, i64) = db
        .query_row(SQL_USAGE, params!["2026-10"], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap();
    assert_eq!((bytes, w80, w100), (150, 0, 0));
    let r1: i64 = db
        .query_row("SELECT egress_bytes FROM sfu_room_usage WHERE month='2026-10' AND room_id='r1'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(r1, 150);

    db.execute(SQL_SET_WARNED, params![1, 0, "2026-10"]).unwrap();
    db.execute(SQL_SET_WARNED, params![0, 0, "2026-10"]).unwrap();
    let (w80, w100): (i64, i64) = db
        .query_row(SQL_USAGE, params!["2026-10"], |r| Ok((r.get(1)?, r.get(2)?)))
        .unwrap();
    assert_eq!((w80, w100), (1, 0), "a warning once given stays given");
}

#[test]
fn a_session_is_found_listed_with_its_call_and_pruned() {
    let db = db();
    db.execute(SQL_INSERT_SESSION, params!["s1", "r1", "c1", "u1", 1_000]).unwrap();
    db.execute(SQL_INSERT_SESSION, params!["s2", "r1", "c1", "u2", 1_000]).unwrap();
    db.execute(SQL_INSERT_SESSION, params!["s3", "r1", "c2", "u3", 90_000]).unwrap();
    let (room, user, last): (String, String, Option<i64>) = db
        .query_row(SQL_SESSION, params!["s1"], |r| Ok((r.get(0)?, r.get(2)?, r.get(4)?)))
        .unwrap();
    assert_eq!((room.as_str(), user.as_str(), last), ("r1", "u1", None));
    db.execute(SQL_TOUCH_REPORT, params![1_030, "s1"]).unwrap();
    let last: Option<i64> = db.query_row(SQL_SESSION, params!["s1"], |r| r.get(4)).unwrap();
    assert_eq!(last, Some(1_030));

    let mut stmt = db.prepare(SQL_CALL_SESSIONS).unwrap();
    let mut ids: Vec<String> = stmt
        .query_map(params!["r1", "c1", "u3"], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    ids.sort();
    assert_eq!(ids, ["s1", "s2"], "only the same call's sessions");

    db.execute(SQL_PRUNE_SESSIONS, params![50_000]).unwrap();
    let left: i64 = db.query_row("SELECT COUNT(*) FROM sfu_sessions", [], |r| r.get(0)).unwrap();
    assert_eq!(left, 1);
}

#[test]
fn a_call_is_going_on_while_a_session_of_it_reported_lately() {
    let db = db();
    db.execute(SQL_INSERT_SESSION, params!["s1", "r1", "c1", "u1", 1_000]).unwrap();
    db.execute(SQL_INSERT_SESSION, params!["s2", "r1", "c1", "u2", 3_000]).unwrap();
    let live = |call: &str, since: i64| -> (i64, Option<i64>) {
        db.query_row(SQL_CALL_LIVE, params!["r1", call, since], |r| Ok((r.get(0)?, r.get(1)?))).unwrap()
    };
    assert_eq!(live("c1", 900), (0, Some(1_000)), "opening a session is not media");
    db.execute(SQL_TOUCH_REPORT, params![2_500, "s1"]).unwrap();
    assert_eq!(live("c1", 2_000), (1, Some(1_000)), "a report keeps it going; its age is the first session's");
    assert_eq!(live("c1", 2_600).0, 0, "nothing reported since");
    assert_eq!(live("c2", 0), (0, None), "another call's sessions do not count");
}

/// Opening more sessions buys a member no more report: what one report may count is measured
/// from that member's latest report on ANY session. Per session, 300 sessions opened together
/// could each claim five minutes at full rate — 675 GB, most of a month's 1,000 GB cap, after
/// five minutes of waiting.
#[test]
fn a_members_reports_share_one_clock_however_many_sessions_they_open() {
    let db = db();
    let since = |user: &str| -> Option<i64> {
        db.query_row(SQL_USER_REPORTED_SINCE, params![user], |r| r.get(0)).unwrap()
    };
    assert_eq!(since("mallory"), None, "no session: the caller falls back to the session's own");
    for i in 0..300 {
        db.execute(SQL_INSERT_SESSION, params![format!("s{i}"), "r1", format!("c{i}"), "mallory", 1_000]).unwrap();
    }
    db.execute(SQL_INSERT_SESSION, params!["honest", "r1", "c0", "alice", 1_000]).unwrap();
    let mut counted = 0;
    for i in 0..300 {
        // Every session reports at once, five minutes after they all opened (as `usage` does it:
        // a report that counts nothing touches nothing).
        let now = 1_300;
        let got = policy::clamp_report(i64::MAX, now - since("mallory").unwrap());
        if got > 0 {
            db.execute(SQL_TOUCH_REPORT, params![now, format!("s{i}")]).unwrap();
        }
        counted += got;
    }
    assert_eq!(counted, policy::clamp_report(i64::MAX, 300), "300 sessions are one member's five minutes");
    assert_eq!(since("alice"), Some(1_000), "another member's clock is their own");
}

/// Opening a session was free and unlimited: each `POST /calls/sfu/sessions` is a call to
/// Cloudflare Realtime on the owner's app and a D1 row (audit 2026-10-26, note 1.3). The KV brake
/// in front fails open, so the bound is this count of a member's sessions over the day the table
/// keeps, asked before Cloudflare is.
#[test]
fn a_members_sessions_are_counted_and_bounded_before_cloudflare_is_asked() {
    let db = db();
    let opened = |user: &str, since: i64| -> i64 {
        db.query_row(SQL_USER_SESSIONS_SINCE, params![user, since], |r| r.get(0)).unwrap()
    };
    assert_eq!(opened("mallory", 0), 0);
    for i in 0..5 {
        db.execute(SQL_INSERT_SESSION, params![format!("m{i}"), "r1", "c1", "mallory", 1_000 + i]).unwrap();
    }
    db.execute(SQL_INSERT_SESSION, params!["a0", "r1", "c1", "alice", 1_000]).unwrap();
    assert_eq!(opened("mallory", 0), 5);
    assert_eq!(opened("mallory", 1_003), 2, "only inside the window");
    assert_eq!(opened("alice", 0), 1, "another member's sessions are their own");
    assert!(policy::session_within_bound(policy::MAX_SESSIONS_PER_DAY - 1));
    assert!(!policy::session_within_bound(policy::MAX_SESSIONS_PER_DAY));

    let src = include_str!("mod.rs");
    let start = src.find("pub async fn new_session(").unwrap();
    let body = &src[start..start + src[start..].find("\n}\n").unwrap()];
    let cf = body.find("cf::new_session(").expect("the Cloudflare call");
    for gate in ["user_limit::admit_or_refuse(", "SQL_USER_SESSIONS_SINCE", "session_within_bound("] {
        assert!(body.find(gate).unwrap_or_else(|| panic!("{gate} missing")) < cf, "{gate} after Cloudflare");
    }
    assert!(!body.contains("ratelimit::"), "the pace is exact, never the KV brake that fails open");
    assert!(
        body.find("member(").unwrap() < body.find("user_limit::admit_or_refuse(").unwrap(),
        "keyed by the member, so after the check"
    );
}

/// Audit 2026-12-05, SFU (a)–(c): a member pulls only OTHER members' open sessions, keeps at most
/// two open sessions of their own in one call, and a call refuses a newcomer past `MAX_VIDEO`.
#[test]
fn a_member_never_pulls_their_own_sessions_nor_a_closed_one() {
    let db = db();
    db.execute(SQL_INSERT_SESSION, params!["mine", "r1", "c1", "mallory", 1_000]).unwrap();
    db.execute(SQL_INSERT_SESSION, params!["bob", "r1", "c1", "bob", 1_000]).unwrap();
    db.execute(SQL_INSERT_SESSION, params!["bob-old", "r1", "c1", "bob", 900]).unwrap();
    db.execute("UPDATE sfu_sessions SET closed_at = 1000 WHERE session_id = 'bob-old'", []).unwrap();
    let mut stmt = db.prepare(SQL_CALL_SESSIONS).unwrap();
    let ids: Vec<String> =
        stmt.query_map(params!["r1", "c1", "mallory"], |r| r.get(0)).unwrap().map(Result::unwrap).collect();
    assert_eq!(ids, ["bob"], "not my own session (no relay loop on my own uplink), not a closed one");
}

#[test]
fn opening_a_third_session_in_a_call_closes_the_oldest() {
    let db = db();
    let retire = |now: i64| {
        db.execute(SQL_RETIRE_OLD, params![now, "u1", "r1", "c1", policy::OPEN_SESSIONS_PER_CALL]).unwrap()
    };
    for (i, sid) in ["a", "b", "c", "d"].iter().enumerate() {
        db.execute(SQL_INSERT_SESSION, params![sid, "r1", "c1", "u1", 1_000 + i as i64]).unwrap();
        retire(1_000 + i as i64);
    }
    db.execute(SQL_INSERT_SESSION, params!["other-call", "r1", "c2", "u1", 900]).unwrap();
    db.execute(SQL_INSERT_SESSION, params!["bob", "r1", "c1", "u2", 900]).unwrap();
    retire(2_000);
    let open: Vec<String> = db
        .prepare("SELECT session_id FROM sfu_sessions WHERE closed_at IS NULL ORDER BY session_id")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(open, ["bob", "c", "d", "other-call"], "the newest two of mine in this call; others untouched");
    let closed_at: Option<i64> =
        db.query_row("SELECT closed_at FROM sfu_sessions WHERE session_id='a'", [], |r| r.get(0)).unwrap();
    assert_eq!(closed_at, Some(1_002), "closed when the third opened, never moved again");
}

#[test]
fn a_call_counts_the_other_people_in_it_now() {
    let db = db();
    let others = |caller: &str, since: i64| -> i64 {
        db.query_row(SQL_CALL_OTHERS, params!["r1", "c1", caller, since], |r| r.get(0)).unwrap()
    };
    for i in 0..3 {
        db.execute(SQL_INSERT_SESSION, params![format!("b{i}"), "r1", "c1", "bob", 1_000 + i]).unwrap();
    }
    db.execute(SQL_INSERT_SESSION, params!["e", "r1", "c1", "eve", 1_000]).unwrap();
    db.execute(SQL_INSERT_SESSION, params!["gone", "r1", "c1", "old", 100]).unwrap();
    db.execute(SQL_INSERT_SESSION, params!["m", "r1", "c1", "mallory", 1_000]).unwrap();
    db.execute(SQL_INSERT_SESSION, params!["x", "r1", "c9", "zed", 1_000]).unwrap();
    assert_eq!(others("mallory", 500), 2, "people, not sessions; not me; not a stale one; not another call");
    db.execute(SQL_TOUCH_REPORT, params![1_200, "gone"]).unwrap();
    assert_eq!(others("mallory", 500), 3, "a session that reported lately is in the call");
    db.execute("UPDATE sfu_sessions SET closed_at = 1300 WHERE session_id = 'e'", []).unwrap();
    assert_eq!(others("mallory", 500), 2, "a closed session is nobody");
    assert!(policy::call_has_room(policy::MAX_VIDEO as i64 - 1));
    assert!(!policy::call_has_room(policy::MAX_VIDEO as i64));

    let src = include_str!("mod.rs");
    let start = src.find("pub async fn new_session(").unwrap();
    let body = &src[start..start + src[start..].find("\n}\n").unwrap()];
    let cf = body.find("cf::new_session(").unwrap();
    for gate in ["SQL_CALL_OTHERS", "call_has_room("] {
        assert!(body.find(gate).unwrap_or_else(|| panic!("{gate} missing")) < cf, "{gate} after Cloudflare");
    }
    assert!(body.find("SQL_RETIRE_OLD").unwrap() > cf, "the old side closes only once the new one exists");
}

/// The floor ledger moves only over the state it was read in: two concurrent calls on one session
/// cannot both write, so a pull is never lost and no interval is charged twice.
#[test]
fn the_floor_ledger_moves_only_over_what_was_read() {
    let db = db();
    db.execute(SQL_INSERT_SESSION, params!["s1", "r1", "c1", "u1", 1_000]).unwrap();
    let set = |json: Option<&str>, at: i64, bytes: i64, was: (Option<i64>, Option<&str>, Option<i64>)| -> bool {
        db.query_row(SQL_SET_FLOOR, params![json, at, bytes, "s1", was.0, was.1, was.2], |_| Ok(()))
            .is_ok()
    };
    assert!(set(Some(r#"{"1":"h"}"#), 1_010, 0, (None, None, None)), "the first write over the empty ledger");
    assert!(!set(Some(r#"{"2":"l"}"#), 1_011, 0, (None, None, None)), "a racer that read the empty ledger loses");
    assert!(set(None, 1_020, 937_500, (Some(1_010), Some(r#"{"1":"h"}"#), Some(0))));
    let (json, at, bytes): (Option<String>, i64, i64) = db
        .query_row(SQL_SESSION, params!["s1"], |r| Ok((r.get(6)?, r.get(7)?, r.get(8)?)))
        .unwrap();
    assert_eq!((json, at, bytes), (None, 1_020, 937_500));
}
