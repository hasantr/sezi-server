//! The urgent cap on the exact limiter's own table: an urgent ask past it becomes an ordinary wake,
//! never a refusal, and a blocked pair's spent ring stays silent.

use super::*;
use crate::contacts::DirectDecision;
use crate::user_limit::take;
use crate::user_limit::tests::{db, T0};

#[test]
fn past_the_cap_an_urgent_ask_is_an_ordinary_wake_and_others_are_untouched() {
    let db = db();
    let ask = |target: &str, at: i64| after_cap(WakeIntent::Urgent, take(&db, &checks("mallory", target), at));
    for i in 0..PER_TARGET_PER_MINUTE {
        assert_eq!(ask("bob", T0 + i as i64), WakeIntent::Urgent, "ring {i} rings");
    }
    assert_eq!(ask("bob", T0 + 20), WakeIntent::Ordinary, "the eleventh in a minute is coalesced, not refused");
    assert_eq!(ask("eve", T0 + 20), WakeIntent::Urgent, "another person's ring is counted apart");
    assert_eq!(ask("bob", T0 + 60 + 6 + 1), WakeIntent::Urgent, "a minute (and a slot) later it rings again");

    assert_eq!(after_cap(WakeIntent::Urgent, Gate::Unavailable), WakeIntent::Ordinary, "no count, no ring");
    assert_eq!(after_cap(WakeIntent::Silent, Gate::Unavailable), WakeIntent::Silent);
    assert_eq!(after_cap(WakeIntent::Ordinary, Gate::Refused { retry_after_s: 9 }), WakeIntent::Ordinary);
}

/// A course session's start rings every member of a large room within seconds: under the cap.
#[test]
fn one_ring_to_every_member_of_a_large_room_rings() {
    let db = db();
    for i in 0..500 {
        let gate = take(&db, &checks("teacher", &format!("member-{i}")), T0 + i / 100);
        assert_eq!(after_cap(WakeIntent::Urgent, gate), WakeIntent::Urgent, "member {i}");
    }
    let mut rung = 0;
    for i in 500..800 {
        if take(&db, &checks("teacher", &format!("member-{i}")), T0 + 5) == Gate::Allowed {
            rung += 1;
        }
    }
    assert_eq!(rung, PER_SENDER_PER_MINUTE - 500, "the sender's whole minute is bounded too");
}

/// The cap is applied to the ASK, so a blocked pair sharing a room keeps its silence once the
/// ring is spent rather than gaining an ordinary, visible wake.
#[test]
fn a_spent_ring_between_a_blocked_pair_stays_silent() {
    let spent = after_cap(WakeIntent::Urgent, Gate::Refused { retry_after_s: 30 });
    assert_eq!(DirectDecision::RoomOnly.wake(spent, true), WakeIntent::Silent);
    assert_eq!(DirectDecision::RoomOnly.wake(WakeIntent::Urgent, true), WakeIntent::Urgent);
}

#[test]
fn a_long_target_id_still_makes_a_valid_key() {
    let long = "g".repeat(10_000);
    let [whole, one] = checks(&"u".repeat(36), &long);
    assert!(whole.key.len() <= crate::user_limit::MAX_KEY_LEN && one.key.len() <= crate::user_limit::MAX_KEY_LEN);
    assert_eq!(take(&db(), &checks("u", &long), T0), Gate::Allowed);
}

/// Every door applies it to the ask before the decision, and no door refuses on it.
#[test]
fn both_doors_cap_the_ask_before_the_decision() {
    let http = include_str!("handlers.rs");
    let at = http.find("urgent_wake::capped(").expect("the HTTP door");
    assert!(at < http.find("send_group(&ctx.env").unwrap() && at < http.find(".wake(wake, body.room_ring)").unwrap());
    let ws = include_str!("inbox_do/ws.rs");
    let at = ws.find("urgent_wake::after_cap(").expect("the socket door");
    assert!(at < ws.find("decision.wake(asked").unwrap());
}
