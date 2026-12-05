//! The optional claim secret: who may take an unowned server.
//!
//! Until someone claims it, a fresh server hands its genesis invite to any visitor — through
//! `GET /bootstrap` and printed on the welcome page. On Cloudflare that window is the internet's
//! and lasts minutes; a relay the desktop app installs on a PC binds the LAN, so anyone on the
//! same Wi-Fi could claim it before its owner did.
//!
//! When the worker has `SEZI_CLAIM_SECRET`, the genesis invite is handed out only to a request
//! that carries the same value in the `x-sezi-claim` header, and the welcome page stops printing
//! it. The installer generates the secret and keeps it, so the machine that installed the relay
//! is the one that can claim it. The Cloudflare one-click deploy asks for it too, since 2026-11-03:
//! the template's own `.dev.vars.example` names it, and the deploy page asks for every name there;
//! the app's claim rung then asks the person for the value they chose. Unset, nothing changes and
//! today's window stays: a relay with no secret is still claimable, because refusing would leave
//! a deploy that skipped the field unclaimable for good.
//!
//! Contract with the app (stable wire names):
//!  * the worker reads `SEZI_CLAIM_SECRET` — a `wrangler secret`, or a `.dev.vars` line for a
//!    `wrangler dev` relay;
//!  * the claimant sends it as the `x-sezi-claim` header on `GET /bootstrap` AND on
//!    `POST /auth/redeem` (a genesis invite minted before the secret existed claims nothing
//!    without it — `invite_attribution::CLAIM_INVITE_SQL`);
//!  * `/server/info` and `/capabilities` carry `claim_secret_required: bool`, so another device
//!    can tell the user to claim from the installing machine instead of failing mysteriously.
//!
//! A missing or wrong header gets the closed gate's answer, `410 bootstrap_complete`, byte for
//! byte — the same refusal the ghost-owner recovery gives. A wrong guess must not be told apart
//! from a missing one, and the existence of the secret is already advertised where it is
//! needed (`claim_secret_required`), so a distinct error would only add an oracle.

use worker::{Env, Request};

/// The worker binding that holds the claim secret.
pub(crate) const CLAIM_SECRET_BINDING: &str = "SEZI_CLAIM_SECRET";

/// The request header that carries it. A header, not a query parameter, so the secret stays out
/// of access logs and browser history — the same reasoning as `x-sezgi-admin-key`.
pub(crate) const CLAIM_HEADER: &str = "x-sezi-claim";

/// The configured claim secret, or `None` when there is none.
///
/// `secret` and `var` are the same lookup in this workers-rs (both read `env[name]` as a string),
/// so this one call covers a `wrangler secret`, a `[vars]` entry and a `.dev.vars` line alike. An
/// empty or blank value counts as unset: the button-deploy runtime hands back `Ok("")` for a
/// secret that was never set (see `self_provision::ensure_one_key`), and an empty secret must not
/// become a gate that an empty header opens.
pub(crate) fn configured_secret(env: &Env) -> Option<String> {
    crate::utils::env_text(env, CLAIM_SECRET_BINDING)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Does this server require the claim secret? What `claim_secret_required` advertises.
pub(crate) fn claim_secret_required(env: &Env) -> bool {
    configured_secret(env).is_some()
}

/// May this request be handed the genesis invite?
pub(crate) fn claim_authorized(req: &Request, env: &Env) -> bool {
    let submitted = req.headers().get(CLAIM_HEADER).ok().flatten();
    claim_permitted(configured_secret(env).as_deref(), submitted.as_deref())
}

/// Is this request a GUESS at the claim secret — one that must be paid for from its address's door
/// budget (`door_bucket`, the same buckets a refused redeem pays from) before it is compared?
/// Only a non-empty header sent to a relay that has a secret: without a header nothing is guessed,
/// and without a secret nothing can be. Until 2026-12-05 every guess was free apart from the KV
/// brake, which fails open, so a server claimable only by its installer could be claimed by
/// anyone patient enough to guess a short secret.
pub(crate) fn is_claim_guess(req: &Request, env: &Env) -> bool {
    let submitted = req.headers().get(CLAIM_HEADER).ok().flatten();
    claim_guess(configured_secret(env).as_deref(), submitted.as_deref())
}

fn claim_guess(expected: Option<&str>, submitted: Option<&str>) -> bool {
    expected.is_some() && submitted.is_some_and(|s| !s.trim().is_empty())
}

/// The decision itself, pure so it is tested: no secret configured → anyone (today's behaviour);
/// a secret configured → only a header that matches it, compared in constant time.
fn claim_permitted(expected: Option<&str>, submitted: Option<&str>) -> bool {
    match expected {
        None => true,
        Some(expected) => {
            submitted.is_some_and(|s| crate::auth::hashing::secret_eq(s.trim(), expected))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{claim_guess, claim_permitted};

    /// A guess is paid for only when there is something to guess and something was guessed.
    #[test]
    fn only_a_header_sent_to_a_relay_with_a_secret_is_a_guess() {
        assert!(claim_guess(Some("s"), Some("wrong")));
        assert!(claim_guess(Some("s"), Some("s")), "reserved first, refunded once it matched");
        assert!(!claim_guess(Some("s"), None), "no header: the closed gate, nothing guessed");
        assert!(!claim_guess(Some("s"), Some("  ")));
        assert!(!claim_guess(None, Some("anything")), "no secret: nothing to guess");
    }

    /// The guess is reserved from the door's D1 buckets (keyed by `door_address`, so an IPv6 /64
    /// and /48 share one budget) BEFORE the comparison, and given back only when it matched.
    #[test]
    fn bootstrap_pays_for_a_guess_before_comparing_and_refunds_only_a_match() {
        let src = include_str!("bootstrap.rs");
        let body = &src[src.find("pub async fn bootstrap(").unwrap()..];
        let body = &body[..body.find("\n}\n").unwrap()];
        let guess = body.find("is_claim_guess(").expect("the guess test");
        let reserve = body.find("door_bucket::reserve_door(").expect("the reservation");
        let compare = body.find("claim_authorized(").expect("the comparison");
        let refund = body.find("door_bucket::refund_door(").expect("the refund");
        assert!(guess < reserve && reserve < compare && compare < refund);
        let refusal = &body[compare..refund];
        assert!(refusal.contains("bootstrap_complete"), "a wrong guess keeps its miss and gets the closed gate");
    }

    /// "Deploy to Cloudflare" asks for every name in the template's `.dev.vars.example` (audit
    /// 2026-11-03 finding #6). The claim key must be one, uncommented; and nothing else may be
    /// there, since an example value there can end up deployed as the real one (the monorepo's
    /// own file carries `ADMIN_INVITE_KEY="dev-secret"` and a placeholder PEM, for `wrangler dev`).
    #[test]
    fn the_deploy_button_asks_for_the_claim_key_and_nothing_else() {
        let example = include_str!("../../template/.dev.vars.example");
        let names: Vec<&str> = example
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| l.split('=').next().unwrap().trim())
            .collect();
        assert_eq!(names, vec![super::CLAIM_SECRET_BINDING]);
        let line = example.lines().find(|l| l.starts_with("SEZI_CLAIM_SECRET=")).unwrap();
        assert_eq!(line.trim(), "SEZI_CLAIM_SECRET=\"\"", "no example value to be deployed as is");
        // The sync never copies the monorepo's `wrangler dev` file over it.
        let sync = include_str!("../../scripts/sync-template.sh");
        assert!(!sync.contains("cp -f \"$SRC/.dev.vars.example\""));
    }

    #[test]
    fn without_a_secret_the_claim_window_is_unchanged() {
        assert!(claim_permitted(None, None));
        assert!(claim_permitted(None, Some("anything")));
    }

    #[test]
    fn with_a_secret_only_the_matching_header_may_claim() {
        let secret = Some("s3cr3t-from-the-installer");
        assert!(claim_permitted(secret, Some("s3cr3t-from-the-installer")));
        assert!(!claim_permitted(secret, None), "a missing header");
        assert!(!claim_permitted(secret, Some("")), "an empty header");
        assert!(!claim_permitted(secret, Some("s3cr3t-from-the-installe")), "a prefix");
        assert!(!claim_permitted(secret, Some("S3CR3T-FROM-THE-INSTALLER")), "another case");
    }
}
