use crate::auth::middleware::require_active_auth;
use crate::d1util::d1_text;

/// Durable-retry constants for a partially failed group fan-out.
const W4B_INITIAL_BACKOFF_SECS: i64 = 30; // delay from enqueue to the first drain attempt
// The LEASE is the in-flight claim window and is deliberately SEPARATE from the backoff base: it
// must exceed the cron period plus the longest drain, so an overlapping cron cannot re-claim a row
// another drain is still working and double-notify. On failure next_at is overwritten with the
// backoff, so a retry is not delayed; only a CRASHED drain waits out the full lease to self-heal.
const W4B_LEASE_SECS: i64 = 600;
const W4B_BACKOFF_BASE_SECS: i64 = 120; // 120→240→…→cap
const W4B_MAX_BACKOFF_SECS: i64 = 3600; // a long outage retries hourly and is NEVER deleted
use crate::messages::inbox_do::live_frames;
use crate::push::coalesce::WakeIntent;
use crate::respond::{json_err, no_content, passthrough};
use crate::utils::now_secs;
use serde::Deserialize;
use worker::*;

/// HTTP and WebSocket transports must consume the same per-operation buckets.
/// Keeping key construction here prevents a hot-WS path from silently drifting
/// from its HTTP fallback again.
pub(crate) fn send_rate_limit_key(user_id: &str) -> String {
    format!("msg:send:{user_id}")
}

pub(crate) fn read_rate_limit_key(user_id: &str) -> String {
    format!("msg:read:{user_id}")
}

/// A member's sends, HTTP and socket together: 300 a minute (`crate::user_limit`).
pub(crate) fn send_limit(user_id: &str) -> crate::user_limit::Check {
    crate::user_limit::Check::new(send_rate_limit_key(user_id), 300, 60)
}

/// A member's read receipts, HTTP and socket together: 300 a minute, apart from the sends.
pub(crate) fn read_limit(user_id: &str) -> crate::user_limit::Check {
    crate::user_limit::Check::new(read_rate_limit_key(user_id), 300, 60)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DirectHttpError {
    status: u16,
    code: &'static str,
}

/// Transport-neutral classification for direct-message authorization. In
/// particular, a D1/query failure is a retryable authorization outage, not an
/// unclassified 500. `not_found_code` preserves each endpoint's wire contract.
/// `room_only_passes`: whether a blocked pair in a common group passes here (a send, which then
/// goes silent) or not (a read receipt: 1:1 traffic, stopped by the block).
fn classify_direct_http(
    decision: std::result::Result<crate::contacts::DirectDecision, ()>,
    not_found_code: &'static str,
    room_only_passes: bool,
) -> std::result::Result<crate::contacts::DirectDecision, DirectHttpError> {
    match decision {
        Ok(d @ crate::contacts::DirectDecision::Allowed) => Ok(d),
        Ok(d @ crate::contacts::DirectDecision::RoomOnly) if room_only_passes => Ok(d),
        Ok(crate::contacts::DirectDecision::RoomOnly) => Err(DirectHttpError {
            status: 403,
            code: "contact_not_authorized",
        }),
        Ok(crate::contacts::DirectDecision::NotFound) => Err(DirectHttpError {
            status: 404,
            code: not_found_code,
        }),
        Ok(crate::contacts::DirectDecision::Denied) => Err(DirectHttpError {
            status: 403,
            code: "contact_not_authorized",
        }),
        Err(()) => Err(DirectHttpError {
            status: 503,
            code: "authorization_unavailable",
        }),
    }
}

/// One item of the envelope batch. For 1:1, `device_id` is the TARGET recipient device (the
/// sender knows it from the bundle → a separate Olm envelope per device). For a GROUP there is
/// NO `device_id`: a single Megolm envelope, whose device fan-out is derived inside the worker.
#[derive(Deserialize)]
struct EnvItem {
    #[serde(default)]
    device_id: Option<String>,
    envelope_b64: String,
}

/// The `/messages/send` body, bit-identical between the HTTP and WS-send paths.
#[derive(Deserialize)]
struct SendBody {
    /// Recipient of a 1:1 direct message. `None` for a group message (`group_id` instead).
    #[serde(default)]
    recipient_id: Option<String>,
    /// Fan out to this group's members. `None` for 1:1.
    #[serde(default)]
    group_id: Option<String>,
    /// The SENDER's device, which lets the recipient pick the right Olm device session; still
    /// carried for a group's single Megolm envelope.
    sender_device_id: String,
    /// One envelope per device. 1:1 has N >= 1; a group has one element with no device_id.
    envelopes: Vec<EnvItem>,
    /// Do NOT send an FCM wake for an offline recipient of this message. The SENDER sets it for
    /// control traffic meaningless to a sleeping device — a capabilities announcement, a
    /// reconnect state digest, a receipt, a typing indicator (the core's `needs_device_wake`).
    ///
    /// It changes nothing about storage or delivery: the envelope is written to the recipient's
    /// pending queue as before and arrives on their next connect. It only declines to spend a
    /// push, a cold start and several seconds of the recipient's radio on it — measured at three
    /// wakes and three full queue drains for one desktop launch, delivering nothing visible.
    #[serde(default)]
    silent: bool,
    /// The sender flagged a ring starting or stopping (the core's waking call signals): an
    /// asleep device's wake goes past the coalescing gate (`push::coalesce`). Sent only when
    /// true; absent = an ordinary wake, as for every client before it.
    #[serde(default)]
    urgent: bool,
    /// 1:1 only, beside `urgent`: the ring is a ROOM's (a group call's join or its leave, a course
    /// session's start), sent pairwise to every member. It matters only between a blocked pair who
    /// share a group (`contacts::DirectDecision::RoomOnly`), where it is the one wake that stays;
    /// anywhere else it changes nothing. Absent = not a room's ring, as for every older client.
    #[serde(default)]
    room_ring: bool,
    /// 1:1 only: worth something only to a recipient device connected now — the typing
    /// indicator. Pushed to a live socket and kept nowhere, else dropped and acked as dropped
    /// (`inbox_do/live_frames.rs`). Absent = stored as always; ignored for a group.
    #[serde(default)]
    live: bool,
}

#[derive(Deserialize)]
struct NotifyResult {
    id: i64,
    #[serde(default)]
    delivered_live: bool,
}

/// The recipient DO's `/notify` body (the 1:1 path; a group goes through `/notify-member`, see
/// `group_fanout`).
#[allow(clippy::too_many_arguments)]
fn build_notify_payload(
    recipient_id: &str,
    sender_id: &str,
    sender_device_id: &str,
    recipient_device_id: Option<&str>,
    envelope_b64: &str,
    group_id: Option<&str>,
    wake: WakeIntent,
    live: bool,
) -> String {
    serde_json::json!({
        "sender_id": sender_id,
        "sender_device_id": sender_device_id,
        "recipient_device_id": recipient_device_id,
        // notify_inner persists this: an offline DO does not know its own user.
        "recipient_id": recipient_id,
        "envelope_b64": envelope_b64,
        "group_id": group_id,
        // Persisted on the pending row, so the backstop alarm does not wake the device later for
        // a message the immediate path deliberately stayed quiet about.
        "silent": wake.silent(),
        // Read by the inbox's wake: past the coalescing gate.
        "urgent": wake.urgent(),
        // Pushed to a live socket or dropped, never stored (`inbox_do/live_frames.rs`).
        "live": live,
    })
    .to_string()
}

/// A SINGLE DO `/notify` attempt (store + WS push). Ok → (pending_id, delivered_live); Err on
/// id_from_name/stub failure, a failed fetch, a non-200 status or an unparseable body.
/// `notify_recipient` calls this at most twice.
async fn notify_once(
    namespace: &ObjectNamespace,
    recipient_id: &str,
    payload: &str,
) -> Result<(i64, bool)> {
    let stub = namespace.id_from_name(recipient_id)?.get_stub()?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post);
    init.with_body(Some(payload.to_string().into()));
    let headers = Headers::new();
    headers.set("content-type", "application/json")?;
    init.with_headers(headers);
    let do_req = Request::new_with_init("https://do.sezgi/notify", &init)?;
    let mut resp = stub.fetch_with_request(do_req).await?;
    if resp.status_code() != 200 {
        return Err(Error::RustError(format!("do_notify_status_{}", resp.status_code())));
    }
    resp.json::<NotifyResult>()
        .await
        .map(|r| (r.id, r.delivered_live))
        .map_err(|_| Error::RustError("do_notify_bad_response".into()))
}

/// `/notify` one user's DO inbox (store + WS push). A `group_id` rides along in the recipient's
/// frame so they take the Megolm decrypt path; a `recipient_device` scopes the pending row to
/// that device (per-device queue + ack isolation). The returned `id` is that RECIPIENT's pending
/// sequence id. A per-device failure surfaces as `Err` rather than being silently skipped, which
/// is what makes it visible during fan-out.
///
/// `live` asks for a live-only delivery (`inbox_do/live_frames.rs`); a live envelope nobody was
/// connected for answers `LIVE_DROPPED_ID`, the id no row has.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn notify_recipient(
    namespace: &ObjectNamespace,
    recipient_id: &str,
    sender_id: &str,
    sender_device_id: &str,
    recipient_device_id: Option<&str>,
    envelope_b64: &str,
    group_id: Option<&str>,
    wake: WakeIntent,
    live: bool,
) -> Result<(i64, bool)> {
    let payload = build_notify_payload(
        recipient_id,
        sender_id,
        sender_device_id,
        recipient_device_id,
        envelope_b64,
        group_id,
        wake,
        live,
    );
    // A bounded in-request retry for a transient DO 5xx / overload / routing error. The DO's own
    // 60s dedup absorbs "it succeeded but the response was lost", so no duplicate pending row
    // appears. Exhausting the attempts returns Err, which the caller counts and enqueues.
    //
    // TWO ATTEMPTS, NOT THREE, AND NOT BACK TO BACK. Three immediate calls to an overloaded
    // Durable Object are an amplifier, not a retry policy — the same question three times inside
    // a few milliseconds, at the moment it is least able to answer — and three subrequests out of
    // a ~50 ceiling (see `messages::budget`), so one struggling member's retries could starve the
    // members behind it. The pause gives the DO time to be re-created, which is the only thing a
    // same-request retry can usefully wait for; everything beyond that is `fanout_retry`'s job.
    const NOTIFY_ATTEMPTS: usize = 2;
    /// Long enough for a DO restart or a routing hiccup to settle, short enough that a group
    /// fan-out of failures does not blow the request's wall clock.
    const NOTIFY_RETRY_DELAY_MS: u64 = 50;
    let mut last_err = Error::RustError("do_notify_failed".into());
    for attempt in 0..NOTIFY_ATTEMPTS {
        if attempt > 0 {
            worker::Delay::from(std::time::Duration::from_millis(NOTIFY_RETRY_DELAY_MS)).await;
        }
        match notify_once(namespace, recipient_id, &payload).await {
            Ok(r) => {
                if attempt > 0 {
                    console_log!(
                        "[deliv] W4 notify retry-recovered: OK on attempt {} (recipient={recipient_id})",
                        attempt + 1
                    );
                }
                return Ok(r);
            }
            Err(e) => last_err = e,
        }
    }
    console_log!("[deliv] W4 notify FAILED after {NOTIFY_ATTEMPTS} attempts (recipient={recipient_id})");
    Err(last_err)
}

// The durable retry queue (cron drain + TTL collector). Declared HERE rather than in
// `messages/mod.rs` so `messages::handlers::drain_fanout_retry` stays the name the scheduler
// already calls — the shape `keys/handlers.rs` uses for `bundle_slot`.
#[path = "fanout_retry.rs"]
mod fanout_retry;
pub(crate) use fanout_retry::{drain_fanout_retry, gc_fanout_retry, D1RetryStore};
#[cfg(test)]
pub(crate) use fanout_retry::{drain_with, RetryQueue, RetryRow, RowWrite};

pub async fn send(mut req: Request, ctx: RouteContext<()>) -> Result<Response> {
    let (sender_id, token_device) = match require_active_auth(&req, &ctx.env).await {
        Ok(auth) => (auth.user_id, auth.device_id),
        Err(resp) => return Ok(resp),
    };
    // Per-user rate limit, so envelopes differing by a byte cannot slip past the 60s dedup and
    // bloat the UserInbox DO's SQLite. 300/60s sits above the busiest legitimate conversation
    // while still cutting automated spam. A group fan-out is ONE hit here however wide it is; the
    // weighted guard further down covers the amplification. Counted exactly in the sender's own
    // inbox, the bucket the socket send shares (`crate::user_limit`); never fails open.
    if let Err(resp) = crate::user_limit::admit_or_refuse(&ctx.env, &sender_id, &[send_limit(&sender_id)]).await {
        return Ok(resp);
    }
    let body: SendBody = match req.json().await {
        Ok(b) => b,
        Err(_) => return json_err(400, "bad_request"),
    };
    // Batch validation is ALL-OR-NOTHING: one out-of-range envelope rejects the whole request, so
    // from the client's view either everything was sent or nothing was and its state stays
    // consistent.
    if body.envelopes.is_empty() || body.envelopes.len() > 100 {
        return json_err(400, "bad_request");
    }
    if body.sender_device_id.is_empty() {
        return json_err(400, "bad_request");
    }
    // Token binding — the trust foundation of every self/echo exclusion: `sender_device_id` MUST
    // match the JWT's `device_id` claim, or an HTTP send could be made on another device's behalf
    // (fake self-copy / group echo injection). The WS-send path is already bound through its
    // socket attachment, so this only closes the HTTP forgery surface.
    if token_device != body.sender_device_id {
        return json_err(403, "device_mismatch");
    }
    // A revoked device cannot send, without waiting out the 15 min access-token TTL, so a stolen
    // device is cut off at revocation. One query per send, no polling.
    if crate::auth::middleware::device_revoked(&ctx.env, &sender_id, &body.sender_device_id).await? {
        return json_err(401, "device_revoked");
    }
    for e in &body.envelopes {
        if e.envelope_b64.len() < 20 || e.envelope_b64.len() > 64 * 1024 {
            return json_err(400, "bad_request");
        }
        // A scheduled release is the relay's alone to hand over, at its time
        // (`scheduled_rules::is_scheduled_envelope`).
        if crate::messages::scheduled_rules::is_scheduled_envelope(&e.envelope_b64) {
            return json_err(400, "bad_request");
        }
    }

    let db = match ctx.env.d1("DB") {
        Ok(db) => db,
        Err(_) => return json_err(503, "authorization_unavailable"),
    };
    let namespace = ctx.env.durable_object("USER_INBOX")?;
    let wake = WakeIntent::from_flags(body.silent, body.urgent);
    // Past the urgent cap the ask is an ordinary wake, never a refusal (`urgent_wake.rs`).
    let target = body.group_id.as_deref().or(body.recipient_id.as_deref()).unwrap_or("");
    let wake = crate::messages::urgent_wake::capped(&ctx.env, &sender_id, target, wake).await;

    // ---- GROUP path: one call per member, the wake sent by the member's inbox (D8) ----
    if let Some(group_id) = body.group_id.as_deref() {
        // A group carries a single Megolm envelope, so exactly one EnvItem with no device_id:
        // the fan-out is derived inside the worker.
        if body.envelopes.len() != 1 || body.envelopes[0].device_id.is_some() {
            return json_err(400, "bad_request");
        }
        let msg = crate::messages::group_fanout::GroupMessage {
            sender_id: sender_id.clone(),
            sender_device_id: body.sender_device_id.clone(),
            envelope_b64: body.envelopes[0].envelope_b64.clone(),
            group_id: group_id.to_string(),
            silent: wake.silent(),
            urgent: wake.urgent(),
        };
        return crate::messages::group_fanout::send_group(&ctx.env, &db, &namespace, msg).await;
    }

    // ---- 1:1 path (batched device fan-out) ----
    let recipient_id = match body.recipient_id.as_deref() {
        Some(r) => r,
        None => return json_err(400, "bad_request"), // neither a recipient nor a group
    };
    if recipient_id.len() != 36 {
        return json_err(400, "bad_request");
    }
    // A self-send is allowed only to a DIFFERENT device (the OutboundCopy self-copy shape), so
    // every EnvItem's device_id must differ from sender_device_id.
    if recipient_id == sender_id {
        let any_same = body
            .envelopes
            .iter()
            .any(|e| e.device_id.as_deref() == Some(body.sender_device_id.as_str()));
        // A self-send without a device_id (target device unknown) is rejected too.
        let any_missing = body.envelopes.iter().any(|e| e.device_id.is_none());
        if any_same || any_missing {
            return json_err(400, "cannot_send_to_self");
        }
    }
    // Contacts/Directory V2: apply one shared server-side gate before any
    // delivery or key-related side effect. Block reason is deliberately merged
    // with missing-grant policy denial. A blocked pair sharing a group passes, with
    // no wake but a room's ring (`DirectDecision::RoomOnly`).
    let wake = match classify_direct_http(
        crate::contacts::direct_decision(&db, &sender_id, recipient_id)
            .await
            .map_err(|_| ()),
        "recipient_not_found",
        true,
    ) {
        Ok(decision) => decision.wake(wake, body.room_ring),
        Err(err) => return json_err(err.status, err.code),
    };
    #[derive(Deserialize)]
    struct Idr {
        #[allow(dead_code)] // fetched only as an existence check; the value is never read
        id: String,
    }
    let recipient: Option<Idr> = db
        .prepare("SELECT id FROM users WHERE id = ? LIMIT 1")
        .bind(&[d1_text(recipient_id)])?
        .first(None)
        .await?;
    if recipient.is_none() {
        return json_err(404, "recipient_not_found");
    }
    // On the 1:1 path `device_id` is MANDATORY: the sender knows the recipient's devices from the
    // bundle, so each envelope targets a concrete device. A device-less 1:1 envelope would create
    // an orphan NULL pending row nobody resolves. NULL is legitimate only via the group fallback.
    if body.envelopes.iter().any(|e| e.device_id.is_none()) {
        return json_err(400, "bad_request");
    }
    // The recipient's published devices, resolved ONCE, in place of a per-envelope
    // `device_revoked` call — which answers a different question: it is false for a device that
    // DOES NOT EXIST, so an invented device id was indistinguishable from a live one and every
    // envelope aimed at one became a `pending` row nobody would ever ack. See
    // `messages::recipient_devices` for what that bought an attacker.
    let recipient_devices =
        crate::messages::recipient_devices::load_recipient_devices(&db, recipient_id).await?;
    // All-or-nothing again: one fabricated target rejects the whole batch, so the sender re-fetches
    // the bundle rather than half-succeeding against a device list it got wrong.
    if body.envelopes.iter().any(|e| {
        e.device_id.as_deref().map(|d| {
            recipient_devices.verdict(d)
                == crate::messages::recipient_devices::DeviceVerdict::Unknown
        }) == Some(true)
    }) {
        return json_err(
            400,
            crate::messages::recipient_devices::UNKNOWN_DEVICE_CODE,
        );
    }
    // Every target revoked: nothing here can be delivered until the sender's device list is
    // fresh, so say that — typed and non-transient — instead of falling through to the
    // "no device took it" 502 below, which the sender retries on its backoff ladder.
    if let Some(refusal) =
        recipient_devices.stale_refusal(body.envelopes.iter().map(|e| e.device_id.as_deref()))
    {
        return crate::respond::json_status(
            crate::messages::recipient_devices::StaleRefusal::HTTP_STATUS,
            &refusal.http_body(),
        );
    }
    // Batched 1:1 fan-out: each EnvItem gets its own /notify(recipient_device). Per-device
    // outcomes are visible to the client — successful devices join `acks`, failed ones drop out.
    let mut acks: Vec<serde_json::Value> = Vec::with_capacity(body.envelopes.len());
    for e in &body.envelopes {
        // A revoked recipient device is SKIPPED, giving 1:1 the parity the group fan-out gets from
        // its JOIN: the worker is the authoritative gate, so the sender's ~2 min stale device
        // cache cannot open a delivery window to a revoked device. An id that was never published
        // at all already rejected the whole request above.
        if let Some(dev) = e.device_id.as_deref() {
            if recipient_devices.verdict(dev)
                != crate::messages::recipient_devices::DeviceVerdict::Active
            {
                continue; // not added to acks → no pending row and no ack for that device
            }
        }
        match notify_recipient(
            &namespace,
            recipient_id,
            &sender_id,
            &body.sender_device_id,
            e.device_id.as_deref(),
            &e.envelope_b64,
            None,
            wake,
            body.live,
        )
        .await
        {
            Ok((id, delivered_live)) => {
                // A dropped live envelope is still this device's ack: nothing failed, there was
                // just nobody there to see it (`inbox_do/live_frames.rs`).
                let dropped = live_frames::is_dropped(body.live, id);
                acks.push(live_frames::ack_item(e.device_id.as_deref(), id, dropped));
                if dropped {
                    continue;
                }
                // Offline on that device → the recipient's inbox sends the content-less wake
                // itself, through its coalescing gate (`inbox_do/wake_gate.rs`), unless the
                // message is silent control traffic, which is stored and delivered on the next
                // connect instead. These lines only say which path asked.
                if !delivered_live {
                    match wake {
                        WakeIntent::Silent => console_log!(
                            "[push] skipped (silent) 1:1 user={recipient_id} dev={:?}",
                            e.device_id
                        ),
                        WakeIntent::Ordinary => console_log!(
                            "[push] waking 1:1 user={recipient_id} dev={:?}",
                            e.device_id
                        ),
                        WakeIntent::Urgent => console_log!(
                            "[push] waking (urgent) 1:1 user={recipient_id} dev={:?}",
                            e.device_id
                        ),
                    }
                }
            }
            Err(_) => { /* per-device failure → drops out of the ack list (visibly) */ }
        }
    }
    // No device succeeded → 502.
    if acks.is_empty() {
        return json_err(502, "do_notify_failed");
    }
    Response::from_json(&serde_json::json!({ "ts": now_secs(), "acks": acks }))
}

#[derive(Deserialize)]
struct ReadBody {
    peer_id: String,
    ids: Vec<i64>,
    /// msg_uids PARALLEL to `ids`, so sibling convergence keeps the uid even when a WS read falls
    /// back to HTTP. An old client or the WS path sends an empty Vec.
    #[serde(default)]
    uids: Vec<String>,
}

pub async fn read(mut req: Request, ctx: RouteContext<()>) -> Result<Response> {
    let (recipient_id, reader_device) = match require_active_auth(&req, &ctx.env).await {
        Ok(auth) => (auth.user_id, auth.device_id),
        Err(resp) => return Ok(resp),
    };
    // Without this guard the WS read limit could simply be bypassed over HTTP, pushing unlimited
    // forward-reads into the peer DO. Its own bucket, so legitimate read traffic does not eat the
    // send quota; the HTTP path rejects with 429 where the WS path silently drops. Exact, in the
    // reader's own inbox (`crate::user_limit`).
    if let Err(resp) = crate::user_limit::admit_or_refuse(&ctx.env, &recipient_id, &[read_limit(&recipient_id)]).await {
        return Ok(resp);
    }
    let body: ReadBody = match req.json().await {
        Ok(b) => b,
        Err(_) => return json_err(400, "bad_request"),
    };
    if body.ids.is_empty() || body.ids.len() > 500 {
        return json_err(400, "bad_request");
    }
    if body.peer_id == recipient_id {
        return json_err(400, "cannot_read_self");
    }
    if body.peer_id.len() != 36 {
        return json_err(400, "bad_request");
    }
    let authz_db = match ctx.env.d1("DB") {
        Ok(db) => db,
        Err(_) => return json_err(503, "authorization_unavailable"),
    };
    if let Err(err) = classify_direct_http(
        crate::contacts::direct_decision(&authz_db, &recipient_id, &body.peer_id)
            .await
            .map_err(|_| ()),
        "not_found",
        false,
    ) {
        return json_err(err.status, err.code);
    }
    // A revoked device must not be able to FORGE a read receipt — revoke parity with the send
    // path, without waiting out the 15 min token TTL.
    if crate::auth::middleware::device_revoked(&ctx.env, &recipient_id, &reader_device).await? {
        return json_err(401, "device_revoked");
    }

    let namespace = ctx.env.durable_object("USER_INBOX")?;
    let stub = namespace.id_from_name(&body.peer_id)?.get_stub()?;
    let payload = serde_json::json!({
        "from": recipient_id,
        "ids": body.ids,
        "uids": body.uids,
    })
    .to_string();
    let mut init = RequestInit::new();
    init.with_method(Method::Post);
    init.with_body(Some(payload.into()));
    let headers = Headers::new();
    headers.set("content-type", "application/json")?;
    init.with_headers(headers);
    let do_req = Request::new_with_init("https://do.sezgi/forward-read", &init)?;
    stub.fetch_with_request(do_req).await?;
    no_content()
}

/// `GET /messages/receipt-sync?since=<seq>` (auth required) → the DO's `{rows, more}`. Cursor-pull
/// the caller's OWN durable `receipt_state`, the HTTP twin of the WS `receipt_sync` frame: a
/// device on the HTTP send fallback converges its outgoing message's stuck tick through here.
/// receipt_state lives in the caller's own inbox, hence `id_from_name(&user_id)`.
pub async fn receipt_sync(req: Request, ctx: RouteContext<()>) -> Result<Response> {
    let user_id = match require_active_auth(&req, &ctx.env).await {
        Ok(auth) => auth.user_id,
        Err(resp) => return Ok(resp),
    };
    // A safely parsed i64 is the only thing interpolated into the DO URL.
    let mut since: i64 = 0;
    let url = req.url()?;
    for (k, v) in url.query_pairs() {
        if k.as_ref() == "since" {
            since = v.parse().unwrap_or(0);
        }
    }
    let namespace = ctx.env.durable_object("USER_INBOX")?;
    let stub = namespace.id_from_name(&user_id)?.get_stub()?; // my OWN inbox
    let do_req = Request::new(
        &format!("https://do.sezgi/receipt-sync?since={since}"),
        Method::Get,
    )?;
    passthrough(stub.fetch_with_request(do_req).await?).await
}

/// `POST /messages/self-read` (auth required), body `{uids:[…]}` forwarded opaquely → the DO's
/// 204. A device of U reports the `msg_uid`s of the incoming messages it read to U's OWN inbox DO
/// → `self_read_state` set-once + a delta to U's other devices. The self-read twin of the `read`
/// receipt, but aimed at my own DO instead of the PEER's.
pub async fn self_read(mut req: Request, ctx: RouteContext<()>) -> Result<Response> {
    let user_id = match require_active_auth(&req, &ctx.env).await {
        Ok(auth) => auth.user_id,
        Err(resp) => return Ok(resp),
    };
    // Its own bucket, and with the body cap below it bounds how fast `self_read_state` can grow.
    // 300/60s sits far above legitimate use — the client batches mark-read through its dwell
    // controller, so ~30-60/min is the practical ceiling. ⚠ The client's send_self_read_durable
    // drops on error without retrying, so a 429 is a lost read; above legitimate use that only
    // costs an abuser their own fabricated reads, but a client-side retry is the honest fix.
    if !crate::ratelimit::check_rate_limit_env(&ctx.env, &format!("msg:selfread:{user_id}"), 300, 60).await {
        return json_err(429, "rate_limited");
    }
    let body = req.text().await.unwrap_or_default();
    // 500 uids x ~40B is about 20KB, so 32KB is generous; larger is an anomaly or abuse.
    if body.len() > 32 * 1024 {
        return json_err(400, "payload_too_large");
    }
    let namespace = ctx.env.durable_object("USER_INBOX")?;
    let stub = namespace.id_from_name(&user_id)?.get_stub()?; // my OWN inbox
    let mut init = RequestInit::new();
    init.with_method(Method::Post);
    init.with_body(Some(body.into()));
    let headers = Headers::new();
    headers.set("content-type", "application/json")?;
    init.with_headers(headers);
    let do_req = Request::new_with_init("https://do.sezgi/self-read", &init)?;
    passthrough(stub.fetch_with_request(do_req).await?).await
}

/// `GET /messages/self-read-sync?since=<seq>` (auth required) → the DO's `{rows, more}`. The
/// sibling-read cursor pull, HTTP twin of the WS `self_read_sync` frame; a new device pulls from
/// since=0 to converge its backlog. Mirrors receipt_sync.
pub async fn self_read_sync(req: Request, ctx: RouteContext<()>) -> Result<Response> {
    let user_id = match require_active_auth(&req, &ctx.env).await {
        Ok(auth) => auth.user_id,
        Err(resp) => return Ok(resp),
    };
    let mut since: i64 = 0;
    let url = req.url()?;
    for (k, v) in url.query_pairs() {
        if k.as_ref() == "since" {
            since = v.parse().unwrap_or(0);
        }
    }
    let namespace = ctx.env.durable_object("USER_INBOX")?;
    let stub = namespace.id_from_name(&user_id)?.get_stub()?; // my OWN inbox
    let do_req = Request::new(
        &format!("https://do.sezgi/self-read-sync?since={since}"),
        Method::Get,
    )?;
    passthrough(stub.fetch_with_request(do_req).await?).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_direct_decision_maps_storage_failure_to_retryable_503() {
        assert_eq!(
            classify_direct_http(Err(()), "recipient_not_found", true),
            Err(DirectHttpError {
                status: 503,
                code: "authorization_unavailable",
            })
        );
    }

    #[test]
    fn http_direct_decision_maps_policy_outcomes_and_endpoint_not_found_code() {
        assert_eq!(
            classify_direct_http(Ok(crate::contacts::DirectDecision::Allowed), "not_found", true),
            Ok(crate::contacts::DirectDecision::Allowed)
        );
        // A blocked pair in a common group: a send passes (and goes silent), a read receipt not.
        assert_eq!(
            classify_direct_http(Ok(crate::contacts::DirectDecision::RoomOnly), "not_found", true),
            Ok(crate::contacts::DirectDecision::RoomOnly)
        );
        assert_eq!(
            classify_direct_http(Ok(crate::contacts::DirectDecision::RoomOnly), "not_found", false),
            Err(DirectHttpError { status: 403, code: "contact_not_authorized" })
        );
        assert_eq!(
            classify_direct_http(Ok(crate::contacts::DirectDecision::Denied), "not_found", true),
            Err(DirectHttpError {
                status: 403,
                code: "contact_not_authorized",
            })
        );
        assert_eq!(
            classify_direct_http(
                Ok(crate::contacts::DirectDecision::NotFound),
                "recipient_not_found",
                true,
            ),
            Err(DirectHttpError {
                status: 404,
                code: "recipient_not_found",
            })
        );
        assert_eq!(
            classify_direct_http(Ok(crate::contacts::DirectDecision::NotFound), "not_found", true),
            Err(DirectHttpError {
                status: 404,
                code: "not_found",
            })
        );
    }

    #[test]
    fn send_and_read_rate_limit_namespaces_are_stable_and_separate() {
        let user = "11111111-2222-3333-4444-555555555555";
        assert_eq!(send_rate_limit_key(user), format!("msg:send:{user}"));
        assert_eq!(read_rate_limit_key(user), format!("msg:read:{user}"));
        assert_ne!(send_rate_limit_key(user), read_rate_limit_key(user));
    }

    /// The in-request notify retry, guarded at source because `notify_recipient` needs a live
    /// Durable Object namespace and its policy is two numbers rather than a behaviour. Both
    /// halves are pinned: the attempt count, and the fact that the second attempt WAITS. Needles
    /// are split with `concat!` so they cannot match themselves in `include_str!`'s copy.
    #[test]
    fn the_in_request_notify_retry_is_bounded_and_paced() {
        const SRC: &str = include_str!("handlers.rs");
        assert!(
            SRC.contains(concat!("NOTIFY_ATTEMPTS: usize", " = 2")),
            "the in-request retry count changed — more than one retry against the same DO belongs \
             in the durable fanout_retry queue, not in the request path"
        );
        assert!(
            SRC.contains(concat!("worker::Delay::", "from(")),
            "the retry lost its pause and is back to hammering the same DO with no delay"
        );
    }
}
