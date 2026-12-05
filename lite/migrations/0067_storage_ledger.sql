-- 0067: the storage ledger (`src/ledger.rs`): every stored byte has a member and a class, and one
-- ceiling per member holds across every class. Expand-only: two new tables, one NULLable column,
-- three indexes. Nothing the previous build reads or writes changes.

-- What a member uses is summed from the rows at every check: each member column needs its index.
CREATE INDEX IF NOT EXISTS idx_media_objects_uploader ON media_objects(uploader_id);
CREATE INDEX IF NOT EXISTS idx_plugin_code_uploader ON plugin_code_objects(uploader_id);

-- The apps part of every member's ceiling. NULL = the relay's default (2 GiB), applied when read.
ALTER TABLE server_settings ADD COLUMN max_member_apps_bytes INTEGER;

-- The owner's ceiling for ONE member (a teacher who keeps course recordings), above or below the
-- server's. No row = the server's ceiling. Gone with the member.
CREATE TABLE IF NOT EXISTS member_storage_limits (
  user_id     TEXT PRIMARY KEY,
  total_bytes INTEGER NOT NULL,
  updated_at  INTEGER NOT NULL
);

-- What a member keeps in one room's plugin log, mirrored from that room's Durable Object (which
-- counts it, `plugin_log_budget.rs`) after each append it accepts. Gone with the room or the member.
CREATE TABLE IF NOT EXISTS member_log_bytes (
  room_id    TEXT NOT NULL,
  user_id    TEXT NOT NULL,
  bytes      INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (room_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_member_log_bytes_user ON member_log_bytes(user_id);
