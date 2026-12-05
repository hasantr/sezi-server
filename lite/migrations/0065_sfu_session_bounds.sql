-- A session's bounds and its floor (audit 2026-12-05; `src/sfu/floor.rs`). Expand-only: every
-- column is NULLable and the previous build never reads one.
--
-- `closed_at`: set when the member opened a newer side in the same call and this one is more than
-- the two a member keeps (`policy::OPEN_SESSIONS_PER_CALL`); the relay takes no call on it since.
-- `pulled_json`: the video tracks this session pulls, mid → simulcast layer, as Cloudflare's
-- answers named them. `floor_at`: when the floor was last accrued. `floor_bytes`: what the floor
-- charged since the session's last usage report.
ALTER TABLE sfu_sessions ADD COLUMN closed_at INTEGER;
ALTER TABLE sfu_sessions ADD COLUMN pulled_json TEXT;
ALTER TABLE sfu_sessions ADD COLUMN floor_at INTEGER;
ALTER TABLE sfu_sessions ADD COLUMN floor_bytes INTEGER;

-- A call's sessions are read at every pull (who may be pulled) and at every session opened (who
-- is in the call, which of mine to close).
CREATE INDEX IF NOT EXISTS idx_sfu_sessions_call ON sfu_sessions(room_id, call_id);
