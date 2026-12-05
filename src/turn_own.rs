//! The owner's OWN TURN server — the second source `turn.rs` can hand a call (2026-12-05).
//!
//! A relay on an ordinary provider (Hetzner, DigitalOcean, a box at home) can carry its calls'
//! relayed media itself: the owner runs coturn beside it (`template/deploy/install-turn.sh`) with
//! the standard TURN REST API shared secret (`use-auth-secret` / `static-auth-secret`), and the
//! relay signs each member's credential with that secret — no request leaves the relay:
//!
//! ```text
//! username   = "<unix expiry>:<user id>"
//! credential = base64(HMAC-SHA1(secret, username))
//! ```
//!
//! coturn recomputes the same HMAC and refuses a username whose expiry has passed, so a leaked
//! credential is good until its expiry and for nothing else. The secret is the strong half: it
//! mints credentials for anyone, which is why it is stored write-only like the Cloudflare token.
//! Nothing here ties `own` to a self-hosted relay: a Cloudflare-hosted relay only signs, so its
//! coturn may live on any box that has raw UDP.
//!
//! Everything in this file is pure (no env, no D1), so the rules are tested natively.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

/// Which source the relay hands a call's TURN credential from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TurnMode {
    /// Cloudflare Realtime TURN, minted per request with the owner's key pair (the old way).
    Cloudflare,
    /// The owner's own TURN server, signed here with its shared secret.
    Own,
    /// No TURN: calls go direct (and over STUN) only.
    Off,
}

impl TurnMode {
    /// The word on the wire and in `server_config.turn_mode`.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            TurnMode::Cloudflare => "cloudflare",
            TurnMode::Own => "own",
            TurnMode::Off => "off",
        }
    }

    /// A stored or env word; anything else is no word at all.
    pub(crate) fn parse(word: &str) -> Option<Self> {
        match word.trim() {
            "cloudflare" => Some(TurnMode::Cloudflare),
            "own" => Some(TurnMode::Own),
            "off" => Some(TurnMode::Off),
            _ => None,
        }
    }
}

/// The mode in force. An explicit choice wins; with none (every relay before the choice existed)
/// the pair that is configured decides — Cloudflare first, which is what such a relay did — so
/// no existing server changes its calls by updating.
pub(crate) fn pick_mode(explicit: Option<TurnMode>, cf_ready: bool, own_ready: bool) -> TurnMode {
    match explicit {
        Some(m) => m,
        None if cf_ready => TurnMode::Cloudflare,
        None if own_ready => TurnMode::Own,
        None => TurnMode::Off,
    }
}

/// The most TURN addresses one server lists; an owner has one box, two transports and TLS.
pub(crate) const MAX_URLS: usize = 8;
/// The longest address accepted.
const MAX_URL_LEN: usize = 256;
/// The shortest shared secret accepted. `install-turn.sh` makes 64 hex characters; a secret short
/// enough to guess mints credentials for anyone.
pub(crate) const MIN_SECRET_LEN: usize = 16;
/// The longest.
const MAX_SECRET_LEN: usize = 512;

/// One TURN address as an `RTCIceServer` takes it: `turn:` or `turns:` (RFC 7065), then a host,
/// with nothing that could break out of a JSON string or a header. `stun:` is not taken: every
/// app already has its own STUN, and a STUN-only list would read as "TURN configured".
pub(crate) fn url_ok(u: &str) -> bool {
    let rest = u.strip_prefix("turns:").or_else(|| u.strip_prefix("turn:"));
    let Some(rest) = rest else {
        return false;
    };
    !rest.is_empty()
        && u.len() <= MAX_URL_LEN
        && !u
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '"' || c == '\\')
}

/// The stored or env list → the addresses it names: separated by newlines, commas or spaces,
/// each trimmed, duplicates dropped. `None` when any address is malformed or there are more than
/// [`MAX_URLS`] — a list that is half wrong is not used half.
pub(crate) fn parse_urls(raw: &str) -> Option<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for u in raw.split(['\n', ',', ' ', '\r']) {
        let u = u.trim();
        if u.is_empty() {
            continue;
        }
        if !url_ok(u) {
            return None;
        }
        if !out.iter().any(|seen| seen == u) {
            out.push(u.to_string());
        }
    }
    (!out.is_empty() && out.len() <= MAX_URLS).then_some(out)
}

/// A shared secret worth storing: long enough not to be guessed, bounded, printable.
pub(crate) fn secret_ok(s: &str) -> bool {
    (MIN_SECRET_LEN..=MAX_SECRET_LEN).contains(&s.len()) && !s.chars().any(|c| c.is_control())
}

/// The REST API credential for `user_id` until `expiry` (unix seconds): `(username, credential)`.
pub(crate) fn credential(secret: &str, user_id: &str, expiry: u64) -> (String, String) {
    let username = format!("{expiry}:{user_id}");
    let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(secret.as_bytes())
        .expect("HMAC takes a key of any length");
    mac.update(username.as_bytes());
    let credential = STANDARD.encode(mac.finalize().into_bytes());
    (username, credential)
}

/// The `iceServers` an app gets: one entry, today's shape (`urls`, `username`, `credential`), so
/// apps already out read it as they read Cloudflare's.
pub(crate) fn ice_servers(urls: &[String], username: &str, credential: &str) -> serde_json::Value {
    serde_json::json!([{ "urls": urls, "username": username, "credential": credential }])
}

#[cfg(test)]
#[path = "turn_own_tests.rs"]
mod tests;
