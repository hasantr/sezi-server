//! Charging the month (`sfu_usage`, `sfu_room_usage`) and the owner's warnings, and moving a
//! session's floor ledger (`floor.rs`) at each of its calls through the relay.

use super::*;

/// What a session's call through the relay did to what it receives.
pub(super) enum FloorEvent<'a> {
    /// A `tracks/new` Cloudflare answered: the request and the answer.
    New(&'a serde_json::Value, &'a serde_json::Value),
    /// A `tracks/update`.
    Update(&'a serde_json::Value),
    /// A `tracks/close`.
    Close(&'a serde_json::Value),
    /// Anything else: the floor accrues, the ledger stays.
    Touch,
    /// A usage report: the floor accrued, and what the floor charged since the last report, are
    /// handed to the report (`floor::report_counts`), which charges them.
    Report,
}

/// Add `bytes` to the month and the room, then set the owner's warnings a crossing earns. With
/// `touch`, the session's last report moves in the same batch.
pub(super) async fn charge(
    env: &Env,
    db: &D1Database,
    room_id: &str,
    bytes: i64,
    touch: Option<(i64, &str)>,
) -> Result<()> {
    if bytes <= 0 {
        return Ok(());
    }
    let month = crate::turn::current_month_utc();
    let mut batch = vec![
        db.prepare(SQL_ADD_USAGE).bind(&[d1_text(&month), d1_int(bytes)])?,
        db.prepare(SQL_ADD_ROOM_USAGE).bind(&[d1_text(&month), d1_text(room_id), d1_int(bytes)])?,
    ];
    if let Some((now, sid)) = touch {
        batch.push(db.prepare(SQL_TOUCH_REPORT).bind(&[d1_int(now), d1_text(sid)])?);
    }
    db.batch(batch).await?;
    let after = month_usage(db, &month).await;
    let cap = config::cap_gb(env, db).await;
    let (w80, w100) = policy::crossed(after.egress_bytes, cap, after.warned_80 != 0, after.warned_100 != 0);
    if w80 || w100 {
        db.prepare(SQL_SET_WARNED)
            .bind(&[d1_int(w80 as i64), d1_int(w100 as i64), d1_text(&month)])?
            .run()
            .await?;
    }
    Ok(())
}

/// Move `sid`'s ledger by `event` at `now`, over the state it read (re-read when another call on
/// the same session moved it first, so no pull is lost). Every event but a report charges the
/// floor its tracks accrued since the last event; a report gets `(floor charged since the last
/// report, floor accrued now)` back and charges what it counts itself.
pub(super) async fn record(
    env: &Env,
    db: &D1Database,
    sid: &str,
    event: FloorEvent<'_>,
    now: i64,
) -> Result<(i64, i64)> {
    for _ in 0..3 {
        let Some(row) = db.prepare(SQL_SESSION).bind(&[d1_text(sid)])?.first::<SessionRow>(None).await? else {
            return Ok((0, 0));
        };
        let before = floor::parse(row.pulled_json.as_deref());
        let accrued = floor::accrue(&before, row.floor_at, now);
        let mut after = before.clone();
        match &event {
            FloorEvent::New(req, answer) => floor::after_new(&mut after, req, answer),
            FloorEvent::Update(req) => floor::after_update(&mut after, req),
            FloorEvent::Close(req) => floor::after_close(&mut after, req),
            FloorEvent::Touch | FloorEvent::Report => {}
        }
        let charged = row.floor_bytes.unwrap_or(0);
        let next_charged = match event {
            FloorEvent::Report => 0,
            _ => charged.saturating_add(accrued),
        };
        let moved = db
            .prepare(SQL_SET_FLOOR)
            .bind(&[
                crate::d1util::d1_opt_text(floor::to_json(&after).as_deref()),
                d1_int(now),
                d1_int(next_charged),
                d1_text(sid),
                crate::d1util::d1_opt_int(row.floor_at),
                crate::d1util::d1_opt_text(row.pulled_json.as_deref()),
                crate::d1util::d1_opt_int(row.floor_bytes),
            ])?
            .first::<serde_json::Value>(None)
            .await?
            .is_some();
        if !moved {
            continue;
        }
        if matches!(event, FloorEvent::Report) {
            return Ok((charged, accrued));
        }
        charge(env, db, &row.room_id, accrued, None).await?;
        return Ok((charged, accrued));
    }
    Ok((0, 0))
}
