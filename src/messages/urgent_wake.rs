//! How often one sender may wake someone past the coalescing gate (audit 2026-12-05).
//!
//! `urgent` is the sender's own word: a ring starting or stopping, which goes past the wake gate
//! (`push/wake.rs`) so a call is not held behind a coalesced wake. Nothing bounded it, so a client
//! could flag every send urgent and turn each one into a push to every device of its target — the
//! battery and the shared push relay paying for it. Past the cap below an urgent send is DEMOTED
//! to an ordinary wake (coalesced like any message), never refused: the envelope is still stored
//! and delivered, only the ring may come a gate later. A limiter that cannot answer demotes too.
//!
//! The demotion is applied to what the sender ASKED, before the contact decision turns it into
//! the wake (`DirectDecision::wake`), so a blocked pair's room-only send stays silent once its
//! ring is spent rather than becoming an ordinary, visible wake.
//!
//! **The numbers.** An honest ring is a 1:1 invite and its cancel, a re-call, a group call's join
//! sent to each member over 1:1 (`room_ring`) — so a course session's start in a large group is
//! one urgent send per member within seconds. Hence two counts: per target (the person, or the
//! group of an HTTP group send) [`PER_TARGET_PER_MINUTE`], far above calling someone, hanging up
//! and calling again; and for the sender as a whole [`PER_SENDER_PER_MINUTE`], above one ring to
//! every member of a several-hundred-member room.

use crate::push::coalesce::WakeIntent;
use crate::user_limit::{Check, Gate};

/// Urgent sends one sender may make to one person (or one group) in a minute.
pub(crate) const PER_TARGET_PER_MINUTE: u64 = 10;
/// Urgent sends one sender may make in a minute, all targets together.
pub(crate) const PER_SENDER_PER_MINUTE: u64 = 600;
const WINDOW_S: u64 = 60;
/// A target id is bounded in the key (a group id comes from the request body).
const TARGET_KEY_CHARS: usize = 64;

/// The two counts an urgent send takes, in the sender's own inbox (`crate::user_limit`).
pub(crate) fn checks(sender: &str, target: &str) -> [Check; 2] {
    let target: String = target.chars().take(TARGET_KEY_CHARS).collect();
    [
        Check::new(format!("wake:urgent:{sender}"), PER_SENDER_PER_MINUTE, WINDOW_S),
        Check::new(format!("wake:urgent:{sender}:{target}"), PER_TARGET_PER_MINUTE, WINDOW_S),
    ]
}

/// What the sender asked, after the cap: urgent only while the counts allowed it.
pub(crate) fn after_cap(asked: WakeIntent, gate: Gate) -> WakeIntent {
    match (asked, gate) {
        (WakeIntent::Urgent, Gate::Allowed) => WakeIntent::Urgent,
        (WakeIntent::Urgent, _) => WakeIntent::Ordinary,
        (other, _) => other,
    }
}

/// The HTTP doors: take the counts only for an urgent ask (one call to the sender's inbox).
pub(crate) async fn capped(env: &worker::Env, sender: &str, target: &str, asked: WakeIntent) -> WakeIntent {
    if !asked.urgent() {
        return asked;
    }
    let gate = crate::user_limit::admit(env, sender, &checks(sender, target)).await;
    if gate != Gate::Allowed {
        worker::console_log!("[push] urgent demoted to ordinary: sender={sender} over the cap");
    }
    after_cap(asked, gate)
}

#[cfg(test)]
#[path = "urgent_wake_tests.rs"]
mod tests;
