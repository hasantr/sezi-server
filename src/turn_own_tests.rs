//! The own-TURN rules: the credential coturn recomputes, the addresses an app is handed, the mode
//! a relay with no explicit choice keeps.

use super::*;

/// The credential is coturn's REST API one, byte for byte: computed independently here with
/// Python's `hmac` (`base64.b64encode(hmac.new(secret, username, hashlib.sha1).digest())`).
#[test]
fn the_credential_is_the_rest_api_hmac() {
    let (user, cred) = credential("0123456789abcdef-own-turn", "u-alice", 1_700_000_000);
    assert_eq!(
        user, "1700000000:u-alice",
        "the expiry first, as coturn reads it"
    );
    assert_eq!(cred, "JTlAQzzeuGxm0kl7N7FzM7F2WrM=");
    let (_, other) = credential("0123456789abcdef-own-turn", "u-bob", 1_700_000_000);
    assert_ne!(cred, other, "each member's credential is their own");
}

#[test]
fn the_answer_keeps_todays_shape() {
    let v = ice_servers(&["turn:t.example:3478?transport=udp".into()], "1:u", "c");
    assert_eq!(v[0]["urls"][0], "turn:t.example:3478?transport=udp");
    assert_eq!(v[0]["username"], "1:u");
    assert_eq!(v[0]["credential"], "c");
}

#[test]
fn only_turn_addresses_are_taken() {
    assert!(url_ok("turn:turn.example.com:3478?transport=udp"));
    assert!(url_ok("turn:203.0.113.7:3478?transport=tcp"));
    assert!(url_ok("turns:turn.example.com:5349?transport=tcp"));
    assert!(
        !url_ok("stun:turn.example.com:3478"),
        "STUN alone is not TURN"
    );
    assert!(!url_ok("https://turn.example.com"));
    assert!(!url_ok("turn:"));
    assert!(
        !url_ok("turn:host\"evil"),
        "nothing that leaves a JSON string"
    );
    assert!(!url_ok("turn:host\nx"));
    assert!(!url_ok(&format!("turn:{}", "a".repeat(300))));
}

#[test]
fn a_list_is_used_whole_or_not_at_all() {
    let raw = "turn:a.example:3478?transport=udp\nturn:a.example:3478?transport=tcp, turns:a.example:5349\n";
    assert_eq!(parse_urls(raw).unwrap().len(), 3);
    assert_eq!(
        parse_urls("turn:a:1 turn:a:1").unwrap().len(),
        1,
        "a repeat is one address"
    );
    assert_eq!(
        parse_urls("turn:a:1\nhttp://x"),
        None,
        "one bad address spoils the list"
    );
    assert_eq!(parse_urls("  \n "), None);
    let many: Vec<String> = (0..=MAX_URLS).map(|i| format!("turn:h{i}:3478")).collect();
    assert_eq!(parse_urls(&many.join("\n")), None);
}

#[test]
fn a_short_secret_is_refused() {
    assert!(!secret_ok("short"));
    assert!(!secret_ok(&"a".repeat(MIN_SECRET_LEN - 1)));
    assert!(secret_ok(&"a".repeat(MIN_SECRET_LEN)));
    assert!(secret_ok(&"f0".repeat(32)), "what install-turn.sh makes");
    assert!(!secret_ok(&format!("{}\n", "a".repeat(20))));
}

/// A relay updated from before the choice keeps what it did: Cloudflare when that pair is set.
#[test]
fn without_a_choice_the_configured_source_decides() {
    assert_eq!(pick_mode(None, true, true), TurnMode::Cloudflare);
    assert_eq!(pick_mode(None, false, true), TurnMode::Own);
    assert_eq!(pick_mode(None, false, false), TurnMode::Off);
    assert_eq!(
        pick_mode(Some(TurnMode::Own), true, false),
        TurnMode::Own,
        "a choice wins"
    );
    assert_eq!(pick_mode(Some(TurnMode::Off), true, true), TurnMode::Off);
    assert_eq!(TurnMode::parse("own"), Some(TurnMode::Own));
    assert_eq!(TurnMode::parse("coturn"), None);
    for m in [TurnMode::Cloudflare, TurnMode::Own, TurnMode::Off] {
        assert_eq!(TurnMode::parse(m.as_str()), Some(m));
    }
}
