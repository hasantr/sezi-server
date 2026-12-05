//! The exact limiter on rusqlite, through the same statements the inbox runs.

use super::*;
use rusqlite::{types::Value, Connection};

/// The limiter's table on rusqlite; other modules' tests count through it too.
pub(crate) struct Lite(Connection);

impl LimitDb for Lite {
    fn run(&self, sql: &str, binds: &[Bind<'_>]) -> bool {
        let vals: Vec<Value> = binds
            .iter()
            .map(|b| match b {
                Bind::T(s) => Value::Text(s.to_string()),
                Bind::I(n) => Value::Integer(*n),
            })
            .collect();
        self.0.execute(sql, rusqlite::params_from_iter(vals)).is_ok()
    }

    fn slots(&self, bucket: &str) -> Option<Vec<Slot>> {
        let mut stmt = self.0.prepare(SLOTS_SQL).ok()?;
        let rows = stmt
            .query_map([bucket], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .ok()?;
        rows.collect::<std::result::Result<Vec<_>, _>>().ok()
    }
}

pub(crate) fn db() -> Lite {
    let c = Connection::open_in_memory().unwrap();
    c.execute_batch(TABLE_SQL).unwrap();
    c.execute_batch(TABLE_SQL).unwrap(); // made twice: every inbox start runs it
    Lite(c)
}

pub(crate) const T0: i64 = 1_764_892_800; // 2025-12-05 00:00 UTC, a slot boundary for every window here

fn send() -> Check {
    Check::new("msg:send:alice", 300, 60)
}

#[test]
fn three_hundred_sends_a_minute_and_the_next_is_told_when() {
    let db = db();
    for i in 0..300 {
        assert_eq!(take(&db, &[send()], T0 + i / 10), Gate::Allowed, "send {i}");
    }
    let refused = take(&db, &[send()], T0 + 30);
    // The first hits sit in the slot [T0, T0+6): they count until T0+6+60.
    assert_eq!(refused, Gate::Refused { retry_after_s: 36 });
    assert_eq!(take(&db, &[send()], T0 + 65), Gate::Refused { retry_after_s: 1 });
    assert_eq!(take(&db, &[send()], T0 + 66), Gate::Allowed, "the first slot has left");
}

#[test]
fn a_hit_counts_for_at_least_the_window_never_less() {
    let db = db();
    let c = Check::new("k", 1, 60);
    assert_eq!(take(&db, std::slice::from_ref(&c), T0 + 5), Gate::Allowed);
    for t in [T0 + 5, T0 + 30, T0 + 64] {
        assert!(matches!(take(&db, std::slice::from_ref(&c), t), Gate::Refused { .. }), "at {t}");
    }
    assert_eq!(take(&db, &[c], T0 + 66), Gate::Allowed, "at most a slot longer");
}

/// The fan-out bucket weighs a send by the devices it reaches, and a refused request records
/// nothing in ANY bucket it named.
#[test]
fn weighted_and_all_or_nothing() {
    let db = db();
    let fan = |w| Check::weighted("msg:grp_fanout:alice", 6000, 60, w);
    assert_eq!(take(&db, &[send(), fan(5_900)], T0), Gate::Allowed);
    assert!(matches!(take(&db, &[send(), fan(200)], T0 + 1), Gate::Refused { .. }));
    // The refused request took no send: 299 more still fit.
    for i in 0..299 {
        assert_eq!(take(&db, &[send()], T0 + 2), Gate::Allowed, "send {i}");
    }
    assert!(matches!(take(&db, &[send()], T0 + 2), Gate::Refused { .. }));
    assert_eq!(take(&db, &[fan(100)], T0 + 2), Gate::Allowed, "exactly the ceiling fits");
    // A weight that can never fit waits out the window rather than a slot.
    assert_eq!(take(&db, &[fan(7_000)], T0 + 2), Gate::Refused { retry_after_s: 60 });
}

#[test]
fn buckets_are_apart_and_spent_slots_are_pruned() {
    let db = db();
    assert_eq!(take(&db, &[Check::new("a", 1, 60)], T0), Gate::Allowed);
    assert_eq!(take(&db, &[Check::new("b", 1, 60)], T0), Gate::Allowed, "another bucket");
    assert_eq!(take(&db, &[Check::new("c", 1, 30 * 86_400)], T0), Gate::Allowed);
    let rows = |db: &Lite| -> i64 { db.0.query_row("SELECT COUNT(*) FROM user_limit", [], |r| r.get(0)).unwrap() };
    assert_eq!(rows(&db), 3);
    take(&db, &[Check::new("d", 1, 60)], T0 + 3_600);
    assert_eq!(rows(&db), 2, "a and b gone, the 30-day TURN share kept, d added");
}

#[test]
fn a_malformed_check_is_refused_never_admitted() {
    let db = db();
    for bad in [
        vec![],
        vec![Check::new("", 1, 60)],
        vec![Check::new("k", 0, 60)],
        vec![Check::new("k", 1, 0)],
        vec![Check::new("x".repeat(MAX_KEY_LEN + 1), 1, 60)],
        vec![send(); MAX_CHECKS + 1],
    ] {
        assert_eq!(take(&db, &bad, T0), Gate::Unavailable);
    }
    // A table that is not there (storage gone) refuses too.
    let empty = Lite(Connection::open_in_memory().unwrap());
    assert_eq!(take(&empty, &[send()], T0), Gate::Unavailable);
}

#[test]
fn the_inbox_answer_reads_back_and_only_ok_true_admits() {
    for g in [Gate::Allowed, Gate::Refused { retry_after_s: 7 }, Gate::Unavailable] {
        assert_eq!(read_answer(&answer(g)), g);
    }
    for junk in [serde_json::json!({}), serde_json::json!({"ok": "yes"}), serde_json::json!(null)] {
        assert_eq!(read_answer(&junk), Gate::Unavailable);
    }
    let body: LimitBody = serde_json::from_str(r#"{"checks":[{"key":"k","max":3,"window_s":60}]}"#).unwrap();
    assert_eq!(body.checks[0].weight, 1, "weight defaults to one");
}

/// Every limit that protects SOMEONE ELSE or the owner's bill is counted here, never in the KV
/// brake that fails open (audit 2026-12-05).
#[test]
fn the_limits_that_protect_others_never_go_through_kv() {
    let files: [(&str, &str, &str); 12] = [
        ("messages/handlers.rs", include_str!("messages/handlers.rs"), "send_limit(&sender_id)"),
        ("messages/handlers.rs", include_str!("messages/handlers.rs"), "read_limit(&recipient_id)"),
        ("inbox_do/ws.rs", include_str!("messages/inbox_do/ws.rs"), "send_limit(&sender_id)"),
        ("inbox_do/ws.rs", include_str!("messages/inbox_do/ws.rs"), "read_limit(&reader_id)"),
        ("group_fanout.rs", include_str!("messages/group_fanout.rs"), "fanout_limit("),
        ("scheduled.rs", include_str!("messages/scheduled.rs"), "fanout_limit("),
        ("media/handlers.rs", include_str!("media/handlers.rs"), "media:upload:"),
        ("room_library.rs", include_str!("room_library.rs"), "library:put:"),
        ("keys/handlers.rs", include_str!("keys/handlers.rs"), "bundle:fetch:"),
        ("contacts/requests.rs", include_str!("contacts/requests.rs"), "contact:request:"),
        ("contact_qr.rs", include_str!("contact_qr.rs"), "qr:offer:"),
        ("contact_qr.rs", include_str!("contact_qr.rs"), "qr:claim:"),
    ];
    for (name, src, key) in files {
        let at = src.find(key).unwrap_or_else(|| panic!("{name}: {key} not found"));
        let around = &src[at.saturating_sub(300)..(at + 200).min(src.len())];
        assert!(!around.contains("ratelimit::"), "{name}: {key} is still on the KV brake");
        assert!(around.contains("user_limit") || around.contains("limit_take("), "{name}: {key} is not exact");
    }
}

/// What a bucket holds is read back as the limit counts it, and the read records nothing.
#[test]
fn a_bucket_is_read_back_without_a_hit() {
    let db = db();
    let c = Check::new("turn:issue:alice", 500, 30 * 86_400);
    assert_eq!(held(&db, "turn:issue:alice", T0), Some(0), "nothing yet");
    for i in 0..3 {
        assert_eq!(take(&db, std::slice::from_ref(&c), T0 + i), Gate::Allowed);
    }
    assert_eq!(held(&db, "turn:issue:alice", T0 + 10), Some(3));
    assert_eq!(held(&db, "turn:issue:alice", T0 + 10), Some(3), "reading took nothing");
    assert_eq!(held(&db, "turn:issue:bob", T0 + 10), Some(0), "another member's bucket");
    assert_eq!(held(&db, "turn:issue:alice", T0 + 31 * 86_400 + 400_000), Some(0), "gone past the window");
}
