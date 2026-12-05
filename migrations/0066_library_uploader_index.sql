-- A member's storage ceiling counts the library parts they uploaded (audit 2026-12-05;
-- `src/quota.rs` `member_used_sql`), summed by uploader at every upload. Expand-only: an index.
CREATE INDEX IF NOT EXISTS idx_room_library_objects_uploader ON room_library_objects(uploader_id);
