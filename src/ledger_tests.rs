//! The storage ledger against the real schema: every class summed from its rows, one ceiling
//! across them, the apps part, the owner's figure for one member, the charge as the row's own
//! INSERT (so a racing upload cannot land past the ceiling), and the bytes given back when a row
//! goes.

use super::*;
use rusqlite::{params, Connection};

const MIB: i64 = 1024 * 1024;
const GIB: i64 = 1024 * MIB;

fn db() -> Connection {
    let db = crate::test_schema::full_schema();
    db.execute_batch(
        "INSERT INTO users (id, email, identity_pubkey, created_at) VALUES
           ('owner', 'o@example.test', x'00', 1), ('ayse', 'a@example.test', x'00', 1),
           ('bora', 'b@example.test', x'00', 1);
         INSERT INTO groups (id, name, created_by, created_at, updated_at) VALUES
           ('room-a', 'Physics', 'owner', 1, 1), ('room-b', 'Chemistry', 'owner', 1, 1);",
    )
    .unwrap();
    db
}

fn usage(db: &Connection, who: &str) -> Usage {
    db.query_row(MEMBER_SQL, params![who], |r| {
        Ok(Usage {
            chat_bytes: r.get("chat_bytes")?,
            files_bytes: r.get("files_bytes")?,
            apps_bytes: r.get("apps_bytes")?,
            other_bytes: r.get("other_bytes")?,
            ceiling_bytes: r.get("ceiling_bytes")?,
            apps_ceiling_bytes: r.get("apps_ceiling_bytes")?,
            own_ceiling_bytes: r.get("own_ceiling_bytes")?,
            owner_ceiling_bytes: r.get("owner_ceiling_bytes")?,
            owner_apps_ceiling_bytes: r.get("owner_apps_ceiling_bytes")?,
        })
    })
    .unwrap()
}

/// Whether the statement wrote a row (each door's INSERT says so with RETURNING).
fn wrote(db: &Connection, sql: &str, args: impl rusqlite::Params) -> bool {
    let mut stmt = db.prepare(sql).unwrap();
    let mut rows = stmt.query(args).unwrap();
    rows.next().unwrap().is_some()
}

/// The media door (`media/store_blob.rs`): class `chat`.
fn media(db: &Connection, id: &str, who: &str, size: i64) -> bool {
    wrote(
        db,
        crate::media::store_blob::INSERT_MEDIA_SQL,
        params![id, who, size, 1, 9, "application/octet-stream", None::<String>, None::<String>],
    )
}

/// The library door (`room_library.rs`): class `files`.
fn library(db: &Connection, room: &str, id: &str, who: &str, size: i64) -> bool {
    wrote(
        db,
        crate::room_library::INSERT_OBJECT_SQL,
        params![room, id, who, "part", size, "r2-primary", 1, None::<i64>],
    )
}

/// The plugin-media door (`plugin_media.rs`): class `apps`.
fn plugin_media(db: &Connection, room: &str, id: &str, who: &str, size: i64) -> bool {
    wrote(db, crate::plugin_media::INSERT_META_SQL, params![room, id, who, size, "r2-primary", 1])
}

/// The plugin-code door (`plugin_blob.rs`): class `apps`, an upsert.
fn plugin_code(db: &Connection, room: &str, id: &str, who: &str, size: i64) -> bool {
    wrote(db, crate::plugin_blob::UPSERT_CODE_SQL, params![room, id, who, size, "r2-primary", 1])
}

#[test]
fn the_defaults_in_the_sql_are_the_constants() {
    assert_eq!(DEFAULT_MEMBER_BYTES, 10 * GIB);
    assert_eq!(DEFAULT_MEMBER_APPS_BYTES, 2 * GIB);
    assert!(MEMBER_SQL.contains(&DEFAULT_MEMBER_BYTES.to_string()));
    assert!(MEMBER_SQL.contains(&DEFAULT_MEMBER_APPS_BYTES.to_string()));
    assert_eq!(crate::quota::DEFAULT_USER_STORAGE_BYTES, DEFAULT_MEMBER_BYTES);
    let u = usage(&db(), "ayse");
    assert_eq!((u.used(), u.ceiling_bytes, u.apps_ceiling_bytes), (0, 10 * GIB, 2 * GIB));
}

#[test]
fn every_class_is_summed_from_its_own_rows() {
    let db = db();
    assert!(media(&db, "m1", "ayse", 100));
    assert!(library(&db, "room-a", "obj-000000000001-part", "ayse", 1_000));
    assert!(plugin_media(&db, "room-a", "p1", "ayse", 20));
    assert!(plugin_code(&db, "room-b", "c1", "ayse", 30));
    db.execute(MIRROR_LOG_SQL, params!["room-a", "ayse", 7, 1]).unwrap();
    db.execute(
        "INSERT INTO avatar_objects (user_id, object_id, size_bytes, updated_at) VALUES ('ayse', 'av1', 5, 1)",
        [],
    )
    .unwrap();
    assert!(media(&db, "m2", "bora", 9_999), "another member's bytes are theirs");
    let u = usage(&db, "ayse");
    assert_eq!((u.chat_bytes, u.files_bytes, u.apps_bytes, u.other_bytes), (100, 1_000, 57, 5));
    assert_eq!(u.used(), 1_162);
    let json = u.json();
    assert_eq!(json["classes"]["apps"], 57);
    assert_eq!(json["expiring_bytes"], 100, "only message attachments leave by themselves");
}

/// The charge is the INSERT: at the ceiling the row is not written, whichever door, and an exact
/// fit still is. Two uploads racing the last bytes are two statements — the second sees the first.
#[test]
fn one_ceiling_holds_across_every_door_and_a_race_lands_once() {
    let db = db();
    db.execute("UPDATE server_settings SET max_user_storage_bytes = 1000 WHERE id = 1", []).unwrap();
    assert!(library(&db, "room-a", "obj-000000000001-part", "ayse", 600));
    assert!(media(&db, "m1", "ayse", 300));
    // 100 left: both racers ask for it, only the first lands.
    assert!(media(&db, "m2", "ayse", 100), "an exact fit fits");
    assert!(!media(&db, "m3", "ayse", 1), "the second racer finds the first's row");
    assert!(!library(&db, "room-b", "obj-000000000002-part", "ayse", 1));
    assert!(!plugin_media(&db, "room-a", "p1", "ayse", 1));
    assert!(!plugin_code(&db, "room-a", "c1", "ayse", 1));
    assert_eq!(usage(&db, "ayse").used(), 1000);
    assert!(media(&db, "m4", "bora", 1000), "a ceiling is per member");
    let refused = usage(&db, "ayse").refusal(Class::Files, 1).unwrap();
    assert_eq!((refused.ceiling, refused.limit_bytes), (Ceiling::Member, 1000));
    assert_eq!(refused.body()["scope"], "user_storage", "what every app since 2026-12-05 reads");
}

/// An app can use a member's space, not all of it: the apps part refuses an app's bytes while the
/// member still has room for everything else.
#[test]
fn the_apps_part_holds_apps_alone() {
    let db = db();
    db.execute("UPDATE server_settings SET max_member_apps_bytes = 100 WHERE id = 1", []).unwrap();
    assert!(plugin_media(&db, "room-a", "p1", "ayse", 60));
    db.execute(MIRROR_LOG_SQL, params!["room-b", "ayse", 30, 1]).unwrap();
    assert!(plugin_code(&db, "room-a", "c1", "ayse", 10), "60 + 30 + 10 = the apps ceiling");
    assert!(!plugin_media(&db, "room-b", "p2", "ayse", 1), "past the apps part");
    assert!(!plugin_code(&db, "room-b", "c2", "ayse", 1));
    assert!(media(&db, "m1", "ayse", 5 * MIB), "a photo still fits");
    let r = usage(&db, "ayse").refusal(Class::Apps, 1).unwrap();
    assert_eq!((r.ceiling, r.limit_bytes), (Ceiling::Apps, 100));
    assert_eq!(r.body()["ceiling"], "apps");
    assert_eq!(usage(&db, "ayse").refusal(Class::Chat, 1), None);
    // The apps part never exceeds the member's ceiling.
    db.execute("UPDATE server_settings SET max_user_storage_bytes = 50, max_member_apps_bytes = NULL WHERE id = 1", [])
        .unwrap();
    assert_eq!(usage(&db, "ayse").apps_ceiling_bytes, 50);
}

/// The owner's figure for one member wins over the server's, either way; taking it back returns
/// them to the server's.
#[test]
fn the_owners_figure_for_one_member_wins() {
    let db = db();
    db.execute("UPDATE server_settings SET max_user_storage_bytes = 1000 WHERE id = 1", []).unwrap();
    assert!(media(&db, "m1", "ayse", 1000));
    assert!(!media(&db, "m2", "ayse", 1));
    db.execute(crate::ledger_routes::SET_OWN_CEILING_SQL, params!["ayse", 5000, 1]).unwrap();
    assert!(library(&db, "room-a", "obj-000000000001-part", "ayse", 4000), "the teacher's recordings");
    let u = usage(&db, "ayse");
    assert_eq!((u.ceiling_bytes, u.own_ceiling_bytes, u.owner_ceiling_bytes), (5000, Some(5000), Some(1000)));
    assert_eq!(usage(&db, "bora").ceiling_bytes, 1000, "nobody else moved");
    db.execute(crate::ledger_routes::CLEAR_OWN_CEILING_SQL, params!["ayse"]).unwrap();
    assert_eq!(usage(&db, "ayse").ceiling_bytes, 1000);
}

/// No counter: a row that goes gives its bytes back at once, whatever deleted it.
#[test]
fn a_deleted_row_gives_its_bytes_back() {
    let db = db();
    db.execute("UPDATE server_settings SET max_user_storage_bytes = 1000 WHERE id = 1", []).unwrap();
    assert!(library(&db, "room-a", "obj-000000000001-part", "ayse", 1000));
    assert!(!media(&db, "m1", "ayse", 10));
    assert!(wrote(&db, crate::room_library::DELETE_OBJECT_SQL, params!["room-a", "obj-000000000001-part"]));
    assert!(media(&db, "m1", "ayse", 10));
    db.execute("DELETE FROM media_objects WHERE blob_id = 'm1'", []).unwrap();
    assert_eq!(usage(&db, "ayse").used(), 0);
}

/// The plugin log's mirror follows the room's DO count, and a room's teardown takes it.
#[test]
fn the_plugin_log_mirror_is_set_and_added_to() {
    let db = db();
    db.execute(ADD_LOG_SQL, params!["room-a", "ayse", 10, 1]).unwrap();
    db.execute(ADD_LOG_SQL, params!["room-a", "ayse", 5, 2]).unwrap();
    assert_eq!(usage(&db, "ayse").apps_bytes, 15);
    db.execute(MIRROR_LOG_SQL, params!["room-a", "ayse", 40, 3]).unwrap();
    assert_eq!(usage(&db, "ayse").apps_bytes, 40, "the DO's own count replaces the running sum");
    let teardown = include_str!("groups_delete.rs");
    assert!(teardown.contains("DELETE FROM member_log_bytes WHERE room_id = ?"));
    let removal = include_str!("membership.rs");
    assert!(removal.contains("DELETE FROM member_log_bytes WHERE user_id=?"));
    assert!(removal.contains("DELETE FROM member_storage_limits WHERE user_id=?"));
}

/// The owner's PUT: a ceiling of at least 1 MiB, or null to take it back; anything else is 400.
#[test]
fn the_owner_names_a_ceiling_or_takes_it_back() {
    use crate::ledger_routes::requested_ceiling;
    use serde_json::json;
    assert_eq!(requested_ceiling(&json!({ "ceiling_bytes": 50 * GIB })), Ok(Some(50 * GIB)));
    assert_eq!(requested_ceiling(&json!({ "ceiling_bytes": null })), Ok(None));
    assert_eq!(requested_ceiling(&json!({ "ceiling_bytes": MIB - 1 })), Err(()));
    assert_eq!(requested_ceiling(&json!({ "ceiling_bytes": "big" })), Err(()));
    assert_eq!(requested_ceiling(&json!({})), Err(()), "absent is not 'take it back'");
}

/// Every table that keeps a member's bytes is in a class's sum, and every other table with a size
/// column says why it is charged to no member. A new table that stores bytes and is in neither
/// list fails here: it would be a door no ceiling sees.
#[test]
fn every_table_that_keeps_bytes_is_charged_or_says_why_not() {
    const CHARGED: &[&str] = &[
        "media_objects",
        "room_library_objects",
        "plugin_media_objects",
        "plugin_code_objects",
        "member_log_bytes",
        "avatar_objects",
    ];
    const NOT_CHARGED: &[(&str, &str)] = &[
        ("instrument_pack", "the owner's, one pack"),
        ("app_catalog", "the owner's catalog"),
        ("storage_orphans", "tombstones of blobs already gone from the ledger"),
        ("storage_backends", "a store's own inventory"),
        ("room_library_disk", "a file of the server's own disk, no upload"),
        ("server_stats", "the server total"),
        ("user_storage", "the old counter, written for a build gone back to"),
        ("sfu_room_usage", "call minutes, not storage"),
        ("turn_usage", "call credentials, not storage"),
    ];
    let db = db();
    let tables: Vec<String> = db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    for table in tables {
        let sized: bool = db
            .query_row(
                &format!(
                    "SELECT COUNT(*) > 0 FROM pragma_table_info('{table}') \
                     WHERE name IN ('size_bytes', 'bytes', 'used_bytes', 'media_bytes')"
                ),
                [],
                |r| r.get(0),
            )
            .unwrap();
        if !sized {
            continue;
        }
        let charged = CHARGED.contains(&table.as_str());
        let excused = NOT_CHARGED.iter().any(|(t, _)| *t == table);
        assert!(charged || excused, "{table} keeps bytes and is in no class of the ledger");
        if charged {
            assert!(MEMBER_SQL.contains(&format!("FROM {table} WHERE")), "{table} is not summed");
        }
    }
}

/// Every door names its class, and every class has a door or a mirror.
#[test]
fn every_door_names_its_class() {
    let doors = [Door::Media, Door::BotDocument, Door::PluginMedia, Door::PluginCode, Door::Library, Door::Avatar];
    let classes: Vec<Class> = doors.iter().map(|d| d.class()).collect();
    for c in [Class::Chat, Class::Files, Class::Apps, Class::Other] {
        assert!(classes.contains(&c), "{} has no door", c.name());
    }
    // Each door's INSERT carries the ledger.
    for sql in [
        crate::media::store_blob::INSERT_MEDIA_SQL,
        crate::room_library::INSERT_OBJECT_SQL,
        crate::plugin_media::INSERT_META_SQL,
        crate::plugin_blob::UPSERT_CODE_SQL,
    ] {
        assert!(sql.contains("member_storage_limits"), "{sql}");
    }
}
