//! What a session is charged at least, whatever its member reports (audit 2026-12-05).
//!
//! The month's SFU egress used to be the members' own reports alone (`usage`), so a client that
//! reported nothing — or never reported — received for free, and the owner's monthly cap, the one
//! thing standing between a group call and a Cloudflare bill, never moved. The relay cannot see the
//! media, but it does see every pull: each `tracks/new`, `tracks/update` and `tracks/close` goes
//! through it, and Cloudflare's answer to a pull names each track's `mid` in an SDP whose m-line
//! says whether it is audio or video. So each session keeps a ledger of the VIDEO tracks it pulls
//! and the simulcast layer it asked for (`sfu_sessions.pulled_json`), and is charged at least
//! [`floor_bits_per_sec`] of them for the time between the events the relay sees.
//!
//! **Why not 1.5 Mbit/s a track.** A floor above what an honest call carries would bill the owner
//! for media nobody received and turn the SFU off for everyone early. A pulled audio track is a few
//! dozen kbit/s and with DTX close to nothing, so audio carries no floor; a video track carries half
//! the ceiling of the layer it was asked at (`kSfuEncodings`: l 150, m 500, h 1,500 kbit/s), which
//! a live camera fills and a camera that is off does not. A track pulled with no layer named is
//! charged as the top layer — the app always names one.
//!
//! **What it does not reach.** The floor accrues only at the session's own calls through the relay,
//! and one interval counts at most [`super::policy::MAX_REPORT_GAP_SECS`]: a client that pulls and
//! then never calls the relay again receives unmetered until its connection drops. Only
//! Cloudflare's own analytics could close that; this closes "report zero".

use std::collections::BTreeMap;

/// A session's pulled video tracks: mid → the layer asked (`l`, `m`, `h`).
pub type Pulled = BTreeMap<String, char>;

/// Half the ceiling of each simulcast layer the app publishes (`group_sfu_link.dart`
/// `kSfuEncodings`), in bit/s.
pub const FLOOR_LOW: i64 = 75_000;
pub const FLOOR_MID: i64 = 250_000;
pub const FLOOR_HIGH: i64 = 750_000;

/// The most video tracks a ledger keeps — a call holds at most `MAX_VIDEO` people.
pub const MAX_PULLED: usize = 256;

pub fn parse(json: Option<&str>) -> Pulled {
    json.and_then(|s| serde_json::from_str::<BTreeMap<String, String>>(s).ok())
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(mid, l)| l.chars().next().map(|c| (mid, layer(Some(c)))))
        .collect()
}

pub fn to_json(p: &Pulled) -> Option<String> {
    if p.is_empty() {
        return None;
    }
    let m: BTreeMap<&str, String> = p.iter().map(|(k, v)| (k.as_str(), v.to_string())).collect();
    serde_json::to_string(&m).ok()
}

fn layer(c: Option<char>) -> char {
    match c {
        Some('l') => 'l',
        Some('m') => 'm',
        _ => 'h',
    }
}

fn asked_layer(track: &serde_json::Value) -> char {
    layer(
        track
            .pointer("/simulcast/preferredRid")
            .and_then(|r| r.as_str())
            .and_then(|r| r.chars().next()),
    )
}

/// The m-line kind of every mid in an SDP: `true` for video.
pub fn sdp_video_mids(sdp: &str) -> BTreeMap<String, bool> {
    let mut out = BTreeMap::new();
    let mut video = None;
    for line in sdp.lines().map(str::trim) {
        if let Some(media) = line.strip_prefix("m=") {
            video = Some(media.starts_with("video"));
        } else if let (Some(v), Some(mid)) = (video, line.strip_prefix("a=mid:")) {
            out.entry(mid.trim().to_string()).or_insert(v);
        }
    }
    out
}

/// A `tracks/new` Cloudflare answered: every remote track it pulled whose m-line is video goes
/// into the ledger at the layer the request asked. Without an SDP in the answer, a pull that asked
/// for a layer is taken as video.
pub fn after_new(pulled: &mut Pulled, request: &serde_json::Value, answer: &serde_json::Value) {
    let kinds = answer
        .pointer("/sessionDescription/sdp")
        .and_then(|s| s.as_str())
        .map(sdp_video_mids);
    let asked = request.get("tracks").and_then(|t| t.as_array()).cloned().unwrap_or_default();
    for t in answer.get("tracks").and_then(|t| t.as_array()).into_iter().flatten() {
        let Some(mid) = t.get("mid").and_then(|m| m.as_str()) else { continue };
        if t.get("errorCode").is_some_and(|e| !e.is_null()) {
            continue;
        }
        let name = t.get("trackName").and_then(|n| n.as_str());
        let sid = t.get("sessionId").and_then(|n| n.as_str());
        let Some(req) = asked.iter().find(|r| {
            r.get("location").and_then(|l| l.as_str()) == Some("remote")
                && r.get("trackName").and_then(|n| n.as_str()) == name
                && (sid.is_none() || r.get("sessionId").and_then(|s| s.as_str()) == sid)
        }) else {
            continue;
        };
        let video = match &kinds {
            Some(k) => k.get(mid).copied().unwrap_or(true),
            None => req.get("simulcast").is_some(),
        };
        if video && (pulled.len() < MAX_PULLED || pulled.contains_key(mid)) {
            pulled.insert(mid.to_string(), asked_layer(req));
        }
    }
}

/// A `tracks/update`: a pulled video re-asked at another layer.
pub fn after_update(pulled: &mut Pulled, request: &serde_json::Value) {
    for t in request.get("tracks").and_then(|t| t.as_array()).into_iter().flatten() {
        if let Some(mid) = t.get("mid").and_then(|m| m.as_str()) {
            if let Some(l) = pulled.get_mut(mid) {
                *l = asked_layer(t);
            }
        }
    }
}

/// A `tracks/close`: the mids it names are no longer received.
pub fn after_close(pulled: &mut Pulled, request: &serde_json::Value) {
    for t in request.get("tracks").and_then(|t| t.as_array()).into_iter().flatten() {
        if let Some(mid) = t.get("mid").and_then(|m| m.as_str()) {
            pulled.remove(mid);
        }
    }
}

/// The least the ledger's tracks carry, in bit/s.
pub fn floor_bits_per_sec(p: &Pulled) -> i64 {
    p.values()
        .map(|l| match l {
            'l' => FLOOR_LOW,
            'm' => FLOOR_MID,
            _ => FLOOR_HIGH,
        })
        .sum()
}

/// Bytes the ledger is charged for the time since `from` (never more than one report's gap).
pub fn accrue(p: &Pulled, from: Option<i64>, now: i64) -> i64 {
    let Some(from) = from else { return 0 };
    let secs = (now - from).clamp(0, super::policy::MAX_REPORT_GAP_SECS);
    floor_bits_per_sec(p) / 8 * secs
}

/// What one usage report counts: the larger of what the member reported (already clamped) and
/// the floor over the same interval — less what the floor already charged inside it.
pub fn report_counts(reported: i64, floor_charged: i64, floor_now: i64) -> i64 {
    (reported.max(floor_charged + floor_now) - floor_charged).max(0)
}

#[cfg(test)]
#[path = "floor_tests.rs"]
mod tests;
