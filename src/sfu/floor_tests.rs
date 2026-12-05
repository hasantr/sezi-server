//! The floor ledger, pure.

use super::*;
use serde_json::json;

const SDP: &str = "v=0\r\no=- 1 2 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\n\
m=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=mid:0\r\na=recvonly\r\n\
m=video 9 UDP/TLS/RTP/SAVPF 96\r\na=mid:1\r\na=recvonly\r\n\
m=video 9 UDP/TLS/RTP/SAVPF 96\r\na=mid:2\r\na=recvonly\r\n";

fn pull_request() -> serde_json::Value {
    json!({"tracks": [
        {"location": "remote", "sessionId": "s-bob", "trackName": "bob-a"},
        {"location": "remote", "sessionId": "s-bob", "trackName": "bob-v", "simulcast": {"preferredRid": "l"}},
        {"location": "remote", "sessionId": "s-eve", "trackName": "eve-v"},
    ]})
}

fn pull_answer() -> serde_json::Value {
    json!({
        "requiresImmediateRenegotiation": true,
        "sessionDescription": {"type": "offer", "sdp": SDP},
        "tracks": [
            {"mid": "0", "sessionId": "s-bob", "trackName": "bob-a"},
            {"mid": "1", "sessionId": "s-bob", "trackName": "bob-v"},
            {"mid": "2", "sessionId": "s-eve", "trackName": "eve-v"},
        ],
    })
}

#[test]
fn cloudflares_sdp_says_which_pulls_are_video_and_the_request_their_layer() {
    let kinds = sdp_video_mids(SDP);
    assert_eq!(kinds.get("0"), Some(&false));
    assert_eq!(kinds.get("1"), Some(&true));
    let mut p = Pulled::new();
    after_new(&mut p, &pull_request(), &pull_answer());
    // Audio carries no floor; a video with no layer named is charged as the top one.
    assert_eq!(p, [("1".to_string(), 'l'), ("2".to_string(), 'h')].into_iter().collect());
    assert_eq!(floor_bits_per_sec(&p), FLOOR_LOW + FLOOR_HIGH);
    assert_eq!(parse(to_json(&p).as_deref()), p, "the ledger round-trips through its column");
    assert_eq!(to_json(&Pulled::new()), None);
}

#[test]
fn a_refused_track_or_one_nobody_asked_for_is_not_in_the_ledger() {
    let mut answer = pull_answer();
    answer["tracks"][1]["errorCode"] = json!("not_found");
    answer["tracks"][2]["trackName"] = json!("unasked");
    let mut p = Pulled::new();
    after_new(&mut p, &pull_request(), &answer);
    assert!(p.is_empty());
}

#[test]
fn a_layer_change_and_a_close_move_the_ledger() {
    let mut p = Pulled::new();
    after_new(&mut p, &pull_request(), &pull_answer());
    after_update(&mut p, &json!({"tracks": [{"mid": "1", "simulcast": {"preferredRid": "h"}}]}));
    after_update(&mut p, &json!({"tracks": [{"mid": "9", "simulcast": {"preferredRid": "h"}}]}));
    assert_eq!(p.get("1"), Some(&'h'));
    assert_eq!(p.len(), 2, "an update adds nothing");
    after_close(&mut p, &json!({"tracks": [{"mid": "1"}, {"mid": "2"}]}));
    assert!(p.is_empty());
}

#[test]
fn the_floor_accrues_by_time_and_never_past_one_reports_gap() {
    let p: Pulled = [("1".to_string(), 'h')].into_iter().collect();
    assert_eq!(accrue(&p, None, 1_000), 0, "no event before: nothing to accrue from");
    assert_eq!(accrue(&p, Some(1_000), 1_030), FLOOR_HIGH / 8 * 30);
    assert_eq!(accrue(&p, Some(1_000), 99_000), FLOOR_HIGH / 8 * crate::sfu::policy::MAX_REPORT_GAP_SECS);
    assert_eq!(accrue(&p, Some(1_000), 900), 0);
}

/// A member who reports zero is charged the floor; one who reports more is charged their report;
/// what the floor already charged inside the interval is never charged twice.
#[test]
fn a_report_counts_the_larger_of_itself_and_the_floor() {
    assert_eq!(report_counts(0, 0, 500), 500, "reporting zero no longer defeats the cap");
    assert_eq!(report_counts(2_000, 0, 500), 2_000);
    assert_eq!(report_counts(2_000, 300, 500), 1_700, "the floor charged between reports counts toward it");
    assert_eq!(report_counts(100, 300, 500), 500);
    assert_eq!(report_counts(0, 0, 0), 0);
}

/// An honest call is not billed above what it carries: a voice call's floor is nothing, and a
/// crowded video call at the low layer sits under its ceiling.
#[test]
fn the_floor_stays_under_an_honest_call() {
    let mut p = Pulled::new();
    let audio_only = json!({"tracks": [{"location": "remote", "sessionId": "s", "trackName": "a"}]});
    let answer = json!({"sessionDescription": {"sdp": "m=audio 9 X 111\r\na=mid:0\r\n"},
        "tracks": [{"mid": "0", "sessionId": "s", "trackName": "a"}]});
    after_new(&mut p, &audio_only, &answer);
    assert_eq!(floor_bits_per_sec(&p), 0);
    const { assert!(FLOOR_LOW * 2 == 150_000 && FLOOR_MID * 2 == 500_000 && FLOOR_HIGH * 2 == 1_500_000) };
}
