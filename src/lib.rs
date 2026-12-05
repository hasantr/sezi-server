use crate::auth::jwt::public_jwk;
use crate::respond::json_err;
use worker::*;

mod admin;
mod auth;
mod body_read;
mod bots;
mod cf_analytics;
mod contact_grant;
mod contact_qr;
mod contacts;
mod d1util;
mod disk;
mod disk_catalog;
mod drive;
mod devices;
mod door_bucket;
mod door_cors;
mod email;
mod groups;
mod instrument_pack;
mod invite_page;
mod keys;
mod ledger;
mod ledger_routes;
mod maintenance;
mod media;
mod membership;
mod messages;
mod page_cursor;
mod plugin_allowlist;
mod ai_policy;
mod app_catalog;
mod app_catalog_flow;
mod plugin_blob;
mod plugin_log;
mod plugin_limits;
mod plugin_log_budget;
mod plugin_media;
mod push;
mod quota;
mod ratelimit;
mod realtime;
mod respond;
mod room_library;
mod self_provision;
mod sfu;
mod server;
mod server_update;
mod sigv4;
mod storage;
#[cfg(test)]
mod crypto_vectors_tests;
#[cfg(test)]
mod template_tests;
#[cfg(test)]
mod test_schema;
mod turn;
mod turn_own;
mod usage;
mod user_limit;
mod utils;
mod welcome;
mod privacy;

pub use messages::inbox_do::UserInbox;
pub use plugin_log::PluginRoomLog;

#[event(start)]
fn start() {
    console_error_panic_hook::set_once();
}

/// Daily cleanup cron — driven by `[triggers] crons` in wrangler.toml. The daily body is
/// `maintenance::run_daily`, SHARED with the lazy path. Every cron run refreshes its own timestamp,
/// so on a cron-enabled deployment the lazy path stays asleep (see the maintenance.rs header); on a
/// cron-less template deployment all maintenance runs off the lazy path instead.
#[event(scheduled)]
async fn scheduled(event: ScheduledEvent, env: Env, _ctx: ScheduleContext) {
    // Boot guard: the cron can cold-start an isolate BEFORE any fetch does, and the drain touches
    // tables a fresh fork has not created, so migrations and key provisioning must be guaranteed
    // here too. Memoized → a no-op on a warm isolate. What it spent is charged to the drain.
    let provision = self_provision::ensure_ready(&env).await;
    // The order and the drain's purse live in `maintenance::cron_with`, where the budget tests run
    // them against a counted fake.
    maintenance::run_cron(&env, provision, &event.cron()).await;
}

#[event(fetch)]
async fn fetch(req: Request, env: Env, ctx: Context) -> Result<Response> {
    // Boot guard: D1 self-migration + key self-provisioning. Memoized per isolate, so it runs on
    // the first request and adds no D1 round-trip to the hot path afterwards. Must run BEFORE
    // /sync: sync_ws validates a token, so the signing key has to be ready.
    self_provision::ensure_ready(&env).await;

    // Lazy maintenance, for cron-less deployments: the cost on the critical path is a thread_local
    // time comparison (no D1, no await), and the stamp check plus any resulting work happen in the
    // background via `ctx.wait_until`.
    maintenance::maybe_run_lazy(&env, &ctx);

    // /sync WS upgrades are handed straight to the DO — handled before the Router
    // because a WS upgrade requires header passthrough.
    let url = req.url()?;
    let path = url.path().to_string();
    if path == "/sync" {
        return sync_ws(req, env).await;
    }

    // CORS preflight. A browser sends this before any request that carries `Authorization`, and
    // it never reaches the router — there is no `OPTIONS` route and adding sixty of them would
    // be the wrong shape. See `cors_headers` for why the policy is what it is.
    // The door (redeem, the invite page) answers only the web client's origins, not `*` — see
    // `door_cors` for why. Read before the router consumes the request.
    let door = door_cors::is_door_path(&path).then(|| {
        let origin = req.headers().get("origin").ok().flatten();
        let extra = crate::utils::var_or(&env, "SEZI_WEB_ORIGINS", "");
        (origin, extra)
    });
    if req.method() == Method::Options {
        let mut resp = Response::empty()?.with_status(204);
        match &door {
            // A preflight from any other origin is refused, so its POST is never sent.
            Some((origin, extra)) => {
                if !origin.as_deref().is_some_and(|o| door_cors::origin_allowed(o, extra)) {
                    return Ok(Response::empty()?.with_status(403));
                }
                door_cors::apply(resp.headers_mut(), origin.as_deref(), extra)?;
            }
            None => apply_cors(resp.headers_mut())?,
        }
        return Ok(resp);
    }

    let mut resp = Router::new()
        // Root = welcome page (human-readable; a fresh install shows "your server is
        // ready" plus copy-the-address instructions instead of an alarming 404).
        // The API surface is untouched.
        .get_async("/", welcome::welcome)
        // The app's privacy policy, for Google Play's listing (`privacy.rs`).
        .get_async("/gizlilik", privacy::gizlilik)
        .get_async("/privacy", privacy::privacy)
        // The projector URL `<base>/<CODE>`: a page for a browser, JSON for the app, one rate
        // limit for both (`invite_page`). One segment deep, so every static one-segment route
        // here still wins — `invite_page/route_tests.rs` inserts this whole table to prove it.
        .get_async("/:invite", invite_page::invite_page)
        // The app's form of the same question, for an invite it holds as a bearer token: the
        // token goes in the body, never in a URL.
        .post_async("/invites/describe", invite_page::describe_post)
        // `migrations` (additive): `ok`, `failed:<name>` or `unchecked` — an update tells a failed
        // migration from any other failure by it (`self_provision::migration_status`). `ok` stays
        // true either way: the relay serves on the old schema (fail-soft), and liveness probes
        // read only the status code.
        .get("/healthz", |_, _| {
            Response::from_json(&serde_json::json!({
                "ok": true,
                "migrations": self_provision::migration_status(),
            }))
        })
        .get_async("/.well-known/jwks.json", jwks)
        .get_async("/server/info", server::handlers::info)
        .get_async("/capabilities", server::handlers::capabilities)
        .get_async("/bootstrap", auth::bootstrap::bootstrap)
        .post_async("/auth/redeem", auth::invite::redeem)
        .post_async("/auth/verify", auth::verify::verify)
        .post_async("/auth/refresh", auth::refresh::refresh)
        .post_async("/auth/relogin", auth::relogin::relogin)
        .get_async("/auth/me", auth::me::me)
        .patch_async("/auth/profile", auth::profile::update)
        .post_async("/auth/leave", membership::leave)
        .post_async("/admin/invites", admin::invites::create_invite)
        .get_async("/admin/invites", admin::invite_list::list_invites)
        .post_async("/admin/revoke-invite", admin::invites::revoke_invite)
        .get_async("/admin/users", admin::handlers::list_users)
        .post_async("/admin/set-role", admin::handlers::set_role)
        .post_async("/admin/remove-member", admin::handlers::remove_member)
        .post_async(
            "/admin/transfer-ownership",
            admin::handlers::transfer_ownership,
        )
        .patch_async("/admin/server-settings", admin::handlers::update_settings)
        // Owner-only DATA wipe, gated a second time by the `RESET_PASSWORD` secret — a server that
        // never set one cannot be wiped over the network at all. See admin/reset.rs.
        .post_async("/admin/reset", admin::reset::reset)
        // The destruction kit itself: the owner sets it from the app, so a server deployed with the
        // dashboard button is not left unable to reset itself for want of shell access.
        .post_async("/admin/reset-key", admin::reset::set_reset_key)
        // Virtual server directory + account-level contacts (V2). Directory pages never expose
        // email, last-seen, devices or raw key material.
        .get_async("/directory", contacts::directory)
        .get_async("/directory/changes", contacts::directory_changes)
        .get_async("/directory/visibility", contacts::get_visibility)
        .patch_async("/directory/visibility", contacts::set_visibility)
        .get_async("/contacts/state/:user_id", contacts::contact_state)
        .get_async("/contacts/requests", contacts::list_requests)
        .post_async("/contacts/requests", contacts::create_request)
        .post_async("/contacts/requests/:id/respond", contacts::respond_request)
        .post_async("/contacts/requests/:id/revoke", contacts::revoke_request)
        .get_async("/contacts/grants", contacts::list_grants)
        .post_async("/contacts/grants/:id/revoke", contacts::revoke_grant)
        .get_async("/contacts/blocks", contacts::list_blocks)
        .post_async("/contacts/blocks", contacts::block)
        .delete_async("/contacts/blocks/:user_id", contacts::unblock)
        .get_async("/contacts/changes", contacts::contact_changes)
        // Short-lived, single-use mutual contact QR. The raw capability secret is
        // never stored on the server; a claim atomically wins exactly once.
        .post_async("/contacts/qr/offers", contact_qr::create_offer)
        .post_async("/contacts/qr/claims", contact_qr::claim_offer)
        .get_async("/contacts/qr/offers/:id/status", contact_qr::offer_status)
        // CF Analytics config — owner ONLY and WRITE-ONLY: the token can be written here, and no
        // endpoint ever hands it back.
        .patch_async("/admin/cf-config", admin::cf_config::set_cf_config)
        // FCM push config — owner ONLY and WRITE-ONLY, same contract as cf-config.
        .patch_async("/admin/fcm-config", admin::fcm_config::set_fcm_config)
        .patch_async("/admin/turn-config", admin::turn_config::set_turn_config)
        // Group calls through CF Realtime SFU — owner ONLY, the token write-only (sfu_config.rs).
        .patch_async("/admin/sfu-config", admin::sfu_config::set_sfu_config)
        // Self-reported usage statistics, admin/owner-gated. SHADOW MODE: reporting only, no
        // limit is enforced.
        .get_async("/admin/stats", admin::stats::stats)
        // Bots (docs/BOTS_BUILD.md §2.5): the owner's surface, then the program's one route —
        // two segments, so it cannot shadow `/:invite`. The program's key rides in
        // `Authorization`, never in the URL (URLs are logged below).
        .post_async("/admin/bots", bots::admin::create)
        .get_async("/admin/bots", bots::admin::list)
        .patch_async("/admin/bots/:id", bots::admin::update)
        .post_async("/admin/bots/:id/token", bots::admin::renew_token)
        .post_async("/admin/bots/:id/test", bots::admin::test)
        .put_async("/admin/bots/:id/builtin", bots::builtin::put)
        .get_async("/admin/bots/:id/builtin", bots::builtin::get)
        .get_async("/bots", bots::listing::list)
        .delete_async("/admin/bots/:id", bots::admin::delete)
        .post_async("/bot/v1/:method", bots::api::dispatch)
        // Per-group library usage (admin/owner): sizes, counts and dates — never content, which
        // the server does not have. Paged, largest first.
        .get_async("/admin/library", admin::library::usage)
        // Who used what, per member (admin/owner): storage, devices, groups owned, SFU sessions,
        // TURN — never anything about conversations. See admin/member_usage.rs.
        .get_async("/admin/usage/members", admin::member_usage::list)
        .get_async("/admin/usage/members/:id", admin::member_usage::one)
        // The storage ledger (`ledger.rs`): a member's own use by class, and the owner's ceiling
        // for one member.
        .get_async("/storage/me", ledger_routes::mine)
        .put_async("/admin/users/:id/storage", ledger_routes::set_member_ceiling)
        // Shorten the library retention: preview (admin), then apply on an explicit confirm
        // (owner). Deletion itself happens at the nightly sweep. See admin/library_retention.rs.
        .get_async(
            "/admin/library/retention-preview",
            admin::library_retention::preview,
        )
        .post_async("/admin/library/retention", admin::library_retention::apply)
        // Server-wide plugin policy. GET = require_active_auth, i.e. any caller whose account
        // still exists and whose token-bound device is not revoked (their plugin picker filters
        // on the result); POST = require_admin (admin|owner). Not `require_auth`: that one gates
        // on the stateless JWT alone, and a revoked device's access token stays valid for ~15
        // minutes — `admin/mod.rs` has a test that fails the build if an admin module uses it.
        // DISABLED-only storage: a row means the plugin is disabled.
        .get_async("/plugin-policy", admin::plugin_policy::get_plugin_policy)
        .post_async(
            "/admin/plugin-policy",
            admin::plugin_policy::set_plugin_policy,
        )
        // The owner's plugin allowlist (`plugin_allowlist.rs`, Wave C3): its mode and rows, owner
        // only; every member reads them on `GET /plugin-policy`.
        .put_async("/admin/plugin-policy/mode", admin::plugin_allowlist::set_mode)
        .post_async("/admin/plugin-allowlist", admin::plugin_allowlist::add_row)
        .delete_async("/admin/plugin-allowlist/:id", admin::plugin_allowlist::remove_row)
        // Whether the owner forbids AI on this server's content (`ai_policy.rs`): a word the
        // members' apps keep, not something the relay enforces. GET = admin, PUT = owner.
        .get_async("/admin/ai-policy", admin::ai_policy::get_ai_policy)
        .put_async("/admin/ai-policy", admin::ai_policy::set_ai_policy)
        // The server's app catalog (`app_catalog.rs`, Wave C5): every member lists and fetches,
        // the owner adds and removes.
        .get_async("/apps/catalog", admin::app_catalog::list)
        .get_async("/apps/catalog/:id", admin::app_catalog::fetch)
        .put_async("/admin/apps/catalog", admin::app_catalog::add)
        .delete_async("/admin/apps/catalog/:id", admin::app_catalog::remove)
        // The plugin limits the owner sets (`plugin_limits.rs`): GET = admin, PATCH = owner.
        .get_async("/admin/plugin-limits", admin::plugin_limits::get_plugin_limits)
        .patch_async("/admin/plugin-limits", admin::plugin_limits::set_plugin_limits)
        // A self-hosted relay's one-tap update (`server_update.rs`): the owner asks, the box's update
        // timer polls on loopback with its token and reports. Without a token both `/internal/*`
        // routes answer 404.
        .get_async("/admin/server-update", admin::server_update::get_server_update)
        .post_async("/admin/server-update", admin::server_update::request_server_update)
        .patch_async("/admin/server-update", admin::server_update::set_server_update_auto)
        .get_async("/internal/update-request", server_update::internal_request)
        .post_async("/internal/update-result", server_update::internal_result)
        // Pluggable storage — the owner attaches and manages external blob backends. GET/probe =
        // require_admin; POST/PATCH/DELETE/drain = require_owner, because backend credentials are
        // powerful. `config_json` is a secret returned by NO response — WRITE-ONLY, same contract
        // as cf/fcm-config. drain marks a backend for evacuation; the move engine is storage/drain.rs.
        .get_async("/admin/storage", admin::storage::list)
        .post_async("/admin/storage", admin::storage::add)
        .patch_async("/admin/storage/:id", admin::storage::update)
        .delete_async("/admin/storage/:id", admin::storage::remove)
        .post_async("/admin/storage/:id/probe", admin::storage::probe)
        .post_async("/admin/storage/:id/drain", admin::storage::drain)
        // Groups — membership, member-level rather than server-admin.
        .post_async("/groups", groups::create_group)
        .get_async("/groups", groups::list_my_groups)
        .put_async("/drive/personal", drive::put_personal)
        .get_async("/groups/:id/members", groups::group_members)
        .post_async("/groups/:id/add-member", groups::add_member)
        .post_async("/groups/:id/remove-member", groups::remove_member)
        .post_async("/groups/:id/set-role", groups::set_role)
        .post_async("/groups/:id/settings", groups::update_settings)
        .post_async("/groups/:id/accept", groups::accept_invite)
        .post_async("/groups/:id/decline", groups::decline_invite)
        // A room's bots, managed by its admins (`groups_bots.rs`).
        .get_async("/groups/:id/bots", groups::list_room_bots)
        .post_async("/groups/:id/bots", groups::add_room_bot)
        .delete_async("/groups/:id/bots/:bot_id", groups::remove_room_bot)
        // Join requests a class invite left in its landing group (`groups_requests.rs`): the
        // group's admins decide; the requester reads only their own.
        .get_async("/groups/:id/join-requests", groups::list_join_requests)
        .post_async(
            "/groups/:id/join-requests/approve-all",
            groups::approve_all_join_requests,
        )
        .post_async(
            "/groups/:id/join-requests/:user/approve",
            groups::approve_join_request,
        )
        .post_async("/groups/:id/join-requests/:user/deny", groups::deny_join_request)
        .get_async("/join-requests/mine", groups::my_join_requests)
        // Someone already on the server presenting a class invite asks to join its group.
        .post_async("/join-requests/by-invite", groups::request_join_by_invite)
        .delete_async("/groups/:id", groups::delete_group)
        // Multi-device: store and serve the signed device list.
        .put_async("/devices/list", devices::handlers::put_list)
        .get_async("/devices/list/:user_id", devices::handlers::get_list)
        // What the server OBSERVED about my own devices, beside the signed list rather than
        // inside it — the primary signs that document and cannot know when another device last
        // connected. Self only.
        .get_async("/devices/activity", devices::handlers::get_activity)
        // QR device-link flow; all POST, see devices/link.rs.
        .post_async("/devices/link-start", devices::link::link_start)
        .post_async("/devices/link-approve", devices::link::link_approve)
        .post_async("/devices/link-status", devices::link::link_status)
        // The escrowed root: a linked device takes over a lost primary only with an admin's coded
        // approval (devices/takeover.rs, docs/PRIMARY_DEVICE_LOSS_PLAN.md).
        .put_async("/devices/escrow", devices::takeover::put_escrow)
        .post_async("/devices/takeover", devices::takeover::request_takeover)
        .get_async("/devices/takeover", devices::takeover::takeover_status)
        .delete_async("/devices/takeover", devices::takeover::cancel_takeover)
        .get_async("/devices/takeover/against-me", devices::takeover::takeovers_against_me)
        .post_async("/devices/takeover/refuse", devices::takeover::refuse_takeover)
        .get_async("/admin/takeovers", devices::takeover_admin::list_takeovers)
        .post_async("/admin/takeovers/:id/approve", devices::takeover_admin::approve_takeover)
        .get_async("/keys/:user_id/bundle", keys::handlers::bundle)
        .post_async("/keys/otks/replenish", keys::handlers::replenish)
        // Diagnostic: the caller's OWN unconsumed pool depth. `bundle` claims an OTK
        // per active device on every fetch while the core counts only the PreKeys it decrypts,
        // so the local number is not a proxy for this one — the core logs both together.
        .get_async("/keys/otks/count", keys::handlers::otk_count)
        .post_async("/keys/signed-prekey", keys::handlers::rotate_signed_prekey)
        .post_async("/messages/send", messages::handlers::send)
        .post_async("/messages/read", messages::handlers::read)
        // Scheduled messages: held in the sender's own inbox, released by its alarm at the time
        // (`messages/scheduled.rs`). Both act on the caller's own inbox; nothing lists them.
        .post_async("/messages/scheduled", messages::scheduled::put)
        .delete_async("/messages/scheduled/:id", messages::scheduled::cancel)
        // The HTTP twin of receipt-sync: a device without a live WS pulls its own ticks by cursor,
        // returning {rows,more} identical to the WS `receipt_sync` frame.
        .get_async("/messages/receipt-sync", messages::handlers::receipt_sync)
        // Durable sibling-read cursor: a device reports the msg_uids it has read to its own inbox
        // DO (self_read_state), plus a cursor pull. The read-your-own-messages twin of the above.
        .post_async("/messages/self-read", messages::handlers::self_read)
        .get_async(
            "/messages/self-read-sync",
            messages::handlers::self_read_sync,
        )
        // Plugin/feed server log: a per-(room, plugin) append-only encrypted log. append = JWT +
        // active member + author binding → DO; sync = cursor pull. The server stays BLIND to the
        // contents.
        .post_async("/plugin-log/:room/:plugin/append", plugin_log::append)
        .get_async("/plugin-log/:room/:plugin/sync", plugin_log::sync)
        .post_async("/plugin-blob/:room/:id", plugin_blob::put_code)
        .get_async("/plugin-blob/:room/:id", plugin_blob::get_code)
        // Member-uploadable PERSISTENT plugin media — plugin_blob's member-PUT, 50 MiB sibling:
        // active-member PUT/GET, room-scoped R2, quota/usage counters SHARED with regular media.
        .post_async("/plugin-media/:room/:id", plugin_media::put_media)
        .get_async("/plugin-media/:room/:id", plugin_media::get_media)
        // The group LIBRARY (campus plan R1): durable encrypted parts charged to the room, with
        // their own retention and per-group cap. Active-member PUT/GET/list; DELETE by the
        // uploader or a group admin. GET streams. See room_library.rs for the full contract.
        .put_async("/room-library/:room/:id", room_library::put_object)
        .get_async("/room-library/:room/:id", room_library::get_object)
        .delete_async("/room-library/:room/:id", room_library::delete_object)
        .get_async("/room-library/:room", room_library::list_objects)
        .post_async("/room-library/:room/disk", disk::add_to_room)
        .get_async("/room-library/:room/catalogs", disk_catalog::list)
        .post_async("/room-library/:room/catalogs", disk_catalog::share)
        .delete_async("/room-library/:room/catalogs/:cid", disk_catalog::unshare)
        .get_async("/room-library/:room/catalogs/:cid/list", disk_catalog::browse)
        .get_async("/room-library/:room/catalogs/:cid/search", disk_catalog::search)
        .post_async("/room-library/:room/catalogs/:cid/open", disk_catalog::open)
        .get_async("/admin/disk", disk::list)
        .post_async("/admin/disk/prepare", disk::prepare)
        // The operator-hosted instrument pack (music studio): one SoundFont per server. PUT and
        // DELETE are owner-only; both GETs take any active member token. This is the ONE object
        // the relay stores and serves in PLAINTEXT — see instrument_pack.rs for why. The static
        // `meta` segment sits above the bare path, which matchit resolves without ambiguity.
        .put_async("/admin/instrument-pack", instrument_pack::put_pack)
        .delete_async("/admin/instrument-pack", instrument_pack::delete_pack)
        .get_async("/instrument-pack/meta", instrument_pack::meta)
        .get_async("/instrument-pack", instrument_pack::download)
        .post_async("/media/upload", media::handlers::upload)
        // Avatar blob: E2E-encrypted, single-slot, exempt from retention. The static `avatar`
        // segment sits at the same level as the `:id` param — matchit prefers static segments,
        // like the /media/upload + /media/:id/ack mix already here, so there is no conflict.
        .post_async("/media/avatar", media::avatar::upload)
        .get_async("/media/avatar/:id", media::avatar::download)
        .get_async("/media/:id", media::handlers::download)
        .post_async("/media/:id/ack", media::handlers::ack)
        .post_async("/push/register", push::handlers::register)
        .post_async("/push/unregister", push::handlers::unregister)
        // TURN credentials for calls — relaying over the internet, budget-gated.
        .post_async("/turn/credentials", turn::credentials)
        // Group calls through CF Realtime SFU (sfu/mod.rs): members only, their own sessions,
        // pulls within the same call, usage counted toward the owner's cap.
        .get_async("/calls/sfu/status", sfu::status)
        .post_async("/calls/sfu/sessions", sfu::new_session)
        .post_async("/calls/sfu/sessions/:sid/tracks", sfu::tracks)
        .put_async("/calls/sfu/sessions/:sid/renegotiate", sfu::renegotiate)
        .put_async("/calls/sfu/sessions/:sid/tracks/close", sfu::close_tracks)
        .put_async("/calls/sfu/sessions/:sid/tracks/update", sfu::update_tracks)
        .post_async("/calls/sfu/usage", sfu::usage)
        .run(req, env)
        .await?;
    match &door {
        Some((origin, extra)) => door_cors::apply(resp.headers_mut(), origin.as_deref(), extra)?,
        None => apply_cors(resp.headers_mut())?,
    }
    Ok(resp)
}

/// Let a browser talk to this server.
///
/// A native app makes the request it means to make; a page cannot. The browser will not hand back
/// a cross-origin response unless the server says it may, and with an `Authorization` header it
/// will not send the request at all until a preflight `OPTIONS` allows the header.
///
/// **`*`, and it is not a weakening.** CORS is not an authorization boundary: it governs what one
/// ORIGIN may read from another in a browser, and this API is authorized by a bearer token a page
/// only holds if the user put it there. The wildcard also makes credentialed requests illegal, so
/// no cookie or client certificate can ride along. An echoed allow-list buys nothing — a
/// self-hosted server cannot know which page its owner runs the web client from.
///
/// `/sync` is not covered and need not be: a WebSocket handshake is exempt from the same-origin
/// policy, which is also why its token travels as a subprotocol.
fn apply_cors(headers: &mut Headers) -> Result<()> {
    headers.set("Access-Control-Allow-Origin", "*")?;
    headers.set(
        "Access-Control-Allow-Methods",
        "GET, POST, PUT, PATCH, DELETE, OPTIONS",
    )?;
    // `x-sezi-scope-*` is the media upload's group gate (`media/handlers.rs`). A header the client
    // sends but this list omits fails the preflight, and the browser reports it as a generic CORS
    // failure — so the two have to be kept in step by hand. `x-pack-name` is the instrument
    // pack's display name, and `If-None-Match` its conditional GET: neither is CORS-safelisted,
    // so a browser that sent one without this line would be refused before the request left.
    // `x-sezi-library-kind` is the group library's part label (`room_library.rs`).
    headers.set(
        "Access-Control-Allow-Headers",
        "Authorization, Content-Type, If-None-Match, Range, x-sezi-scope-kind, x-sezi-scope-id, x-pack-name, x-sezi-library-kind",
    )?;
    // Without this a page can read only the six CORS-safelisted response headers, so
    // `content-length` — which the media download path checks before allocating — comes back
    // absent rather than wrong. `ETag`/`Content-Range`/`Accept-Ranges` are the instrument pack's
    // resume machinery: unexposed, a page cannot tell a resumed download from a fresh one.
    // `Retry-After` is the auth door's wait (`respond::rate_limited`); unexposed, the browser's
    // door could only say "a few minutes" where the app counts down.
    headers.set(
        "Access-Control-Expose-Headers",
        "Content-Length, Content-Type, ETag, Content-Range, Accept-Ranges, Retry-After",
    )?;
    // One preflight per day per (origin, method, header set) instead of one per request.
    headers.set("Access-Control-Max-Age", "86400")?;
    Ok(())
}

async fn jwks(_req: Request, ctx: RouteContext<()>) -> Result<Response> {
    let jwk = public_jwk(&ctx.env)?;
    let mut resp = Response::from_json(&serde_json::json!({ "keys": [jwk] }))?;
    let headers = resp.headers_mut();
    headers.set("cache-control", "public, max-age=300")?;
    Ok(resp)
}

/// WS /sync upgrade: validate the token, then proxy the original request to the
/// user's DO stub (the WS pair is established inside the DO via header passthrough).
///
/// Auth: `Sec-WebSocket-Protocol: sezgi.bearer.v1, <access_token>` — the first subprotocol names
/// the scheme, the second carries the credential. The token stays out of the URL query, so it
/// never surfaces in Workers tail logs (URLs are logged, headers are not).
///
/// Or `sezgi.refresh.v1, <refresh_token>`: the upgrade is then also the token refresh, and the
/// socket's first frame carries the new pair (`auth::sync_refresh`).
async fn sync_ws(req: Request, env: Env) -> Result<Response> {
    use crate::auth::sync_refresh::{self, SyncCredential};
    let protocol = req.headers().get("Sec-WebSocket-Protocol").ok().flatten();
    let token = match sync_refresh::parse_credential(protocol.as_deref()) {
        Ok(SyncCredential::Bearer(t)) => t,
        Ok(SyncCredential::Refresh(rt)) => return sync_refresh::upgrade(req, &env, &rt).await,
        Err(e) => return json_err(400, e),
    };
    if let Some(refused) = sync_refresh::refuse_planted(&req) {
        return refused;
    }
    let auth = match crate::auth::middleware::validate_active_token(&env, &token).await {
        Ok(auth) => auth,
        Err(resp) => return Ok(resp),
    };
    // "This device connected" — the truest form of the question the devices screen asks, and once
    // per socket rather than once per request. Best-effort: failing to record it is not a reason
    // to refuse the connection. See `touch_device_seen`.
    if let Err(e) =
        crate::auth::middleware::touch_device_seen(&env, &auth.user_id, &auth.device_id).await
    {
        console_log!("last_seen touch failed on sync for {}: {e}", auth.device_id);
    }
    let user_id = auth.user_id;
    let upgrade = req.headers().get("upgrade").ok().flatten();
    if upgrade.as_deref().map(|s| s.to_lowercase()) != Some("websocket".into()) {
        return json_err(426, "expected_websocket");
    }

    let namespace = env.durable_object("USER_INBOX")?;
    let stub = namespace.id_from_name(&user_id)?.get_stub()?;
    stub.fetch_with_request(req).await
}

/// Parse `Sec-WebSocket-Protocol: sezgi.bearer.v1, <token>` and return the token. A `?token=`
/// query param is not accepted.
pub(crate) fn extract_bearer_subprotocol(
    req: &Request,
) -> std::result::Result<String, &'static str> {
    let raw = req
        .headers()
        .get("Sec-WebSocket-Protocol")
        .ok()
        .flatten()
        .ok_or("subprotocol_required")?;
    let parts: Vec<&str> = raw.split(',').map(str::trim).collect();
    if parts.len() != 2 || parts[0] != "sezgi.bearer.v1" {
        return Err("expected_subprotocol_sezgi_bearer_v1");
    }
    if parts[1].is_empty() {
        return Err("token_empty");
    }
    Ok(parts[1].to_string())
}
