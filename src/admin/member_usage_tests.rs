//! Who used what, against the real schema: every figure read back from what the relay keeps,
//! largest storage first, and nothing about what members say to whom.

use super::*;
use rusqlite::{params, Connection};

fn seeded() -> Connection {
    let db = crate::test_schema::full_schema();
    db.execute_batch(
        "INSERT INTO users (id, email, identity_pubkey, display_name, created_at, last_seen_at, kind) VALUES
           ('ayse', 'a@x', 'k', 'Ayşe', 1, 50, 'human'),
           ('bora', 'b@x', 'k', 'Bora', 2, NULL, 'human'),
           ('cem',  'c@x', 'k', NULL,   3, 70, 'human'),
           ('bot1', 'bot@x', 'k', 'Bot', 4, NULL, 'bot');
         INSERT INTO media_objects (blob_id, uploader_id, size_bytes, created_at, expires_at)
           VALUES ('m1', 'ayse', 100, 1, 9), ('m2', 'bora', 300, 1, 9);
         INSERT INTO plugin_media_objects (room_id, blob_id, uploader_id, size_bytes, created_at)
           VALUES ('g1', 'p1', 'bora', 100, 1);
         INSERT INTO room_library_objects (room_id, object_id, uploader_id, size_bytes, created_at)
           VALUES ('g1', 'obj-0000000000000001', 'ayse', 500, 1),
                  ('drive-ayse', 'obj-0000000000000002', 'ayse', 50, 1);
         INSERT INTO groups (id, name, created_by, created_at, updated_at) VALUES ('g1', 'Sınıf', 'ayse', 0, 0);
         INSERT INTO groups (id, name, created_by, created_at, updated_at, kind)
           VALUES ('drive-ayse', '', 'ayse', 0, 0, 'drive_personal');
         INSERT INTO group_members (group_id, user_id, role, joined_at, status) VALUES
           ('g1', 'ayse', 'owner', 0, 'active'), ('g1', 'bora', 'member', 0, 'active'),
           ('drive-ayse', 'ayse', 'owner', 0, 'active');
         INSERT INTO sfu_sessions (session_id, room_id, call_id, user_id, created_at)
           VALUES ('s1', 'g1', 'gcall-1', 'bora', 9), ('s2', 'g1', 'gcall-1', 'bora', 9);",
    )
    .unwrap();
    for (dev, user, revoked) in [
        ("d1", "ayse", None),
        ("d2", "ayse", Some(5)),
        ("d3", "bora", None),
    ] {
        db.execute(
            "INSERT INTO devices (user_id, device_id, role, ed_pub, x_pub, added_at, revoked_at)
             VALUES (?1, ?2, 'primary', x'00', x'00', 0, ?3)",
            params![user, dev, revoked],
        )
        .unwrap();
    }
    db
}

type Line = (String, i64, i64, i64, i64, i64);

fn page(db: &Connection, after: Option<(i64, &str)>, limit: i64) -> Vec<Line> {
    let (s, i) = after.map(|(s, i)| (Some(s), i)).unwrap_or((None, ""));
    let mut stmt = db.prepare(PAGE_SQL).unwrap();
    stmt.query_map(params![s, i, limit], |r| {
        Ok((
            r.get::<_, String>("id")?,
            r.get::<_, i64>("chat_bytes")?
                + r.get::<_, i64>("files_bytes")?
                + r.get::<_, i64>("apps_bytes")?
                + r.get::<_, i64>("other_bytes")?,
            r.get("files_bytes")?,
            r.get("devices")?,
            r.get("groups_owned")?,
            r.get("sfu_sessions")?,
        ))
    })
    .unwrap()
    .collect::<Result<Vec<_>, _>>()
    .unwrap()
}

#[test]
fn members_come_largest_first_with_what_the_relay_keeps() {
    let db = seeded();
    let all = page(&db, None, 10);
    let ids: Vec<&str> = all.iter().map(|l| l.0.as_str()).collect();
    assert_eq!(
        ids,
        ["ayse", "bora", "cem"],
        "largest storage first; a bot is not a member"
    );
    assert_eq!(
        all[0],
        ("ayse".into(), 650, 550, 1, 1, 0),
        "chat + files (a Drive's too); one live device; one group, not the Drive"
    );
    assert_eq!(all[1], ("bora".into(), 400, 0, 1, 0, 2));
    assert_eq!(all[2], ("cem".into(), 0, 0, 0, 0, 0));
}

#[test]
fn the_pages_follow_the_keyset() {
    let db = seeded();
    let first = page(&db, None, 1);
    assert_eq!(first[0].0, "ayse");
    let second = page(&db, Some((first[0].1, &first[0].0)), 1);
    assert_eq!(second[0].0, "bora");
    let third = page(&db, Some((second[0].1, &second[0].0)), 5);
    assert_eq!(
        third.iter().map(|l| l.0.as_str()).collect::<Vec<_>>(),
        ["cem"]
    );
}

/// Each class from its own rows, and the ceiling in force for each member: the owner's figure
/// for one member wins over the server's, which wins over the default.
#[test]
fn every_class_and_each_members_ceiling() {
    let db = seeded();
    db.execute("INSERT INTO member_storage_limits (user_id, total_bytes, updated_at) VALUES ('bora', 5000, 1)", [])
        .unwrap();
    let read = |who: &str| -> (i64, i64, i64, i64, i64, Option<i64>) {
        db.query_row(ONE_SQL, params![who], |r| {
            Ok((
                r.get("chat_bytes")?,
                r.get("files_bytes")?,
                r.get("apps_bytes")?,
                r.get("other_bytes")?,
                r.get("member_ceiling_bytes")?,
                r.get("own_ceiling_bytes")?,
            ))
        })
        .unwrap()
    };
    let ten_gib = crate::ledger::DEFAULT_MEMBER_BYTES;
    assert_eq!(read("ayse"), (100, 550, 0, 0, ten_gib, None));
    assert_eq!(read("bora"), (300, 0, 100, 0, 5000, Some(5000)));
    db.execute("UPDATE server_settings SET max_user_storage_bytes = 7000 WHERE id = 1", []).unwrap();
    assert_eq!(read("ayse").4, 7000, "the server's figure for everyone without their own");
    assert_eq!(read("bora").4, 5000, "the member's own figure wins");
}

#[test]
fn one_member_and_the_head_read() {
    let db = seeded();
    let id: String = db
        .query_row(ONE_SQL, params!["bora"], |r| r.get("id"))
        .unwrap();
    assert_eq!(id, "bora");
    // Last seen is the newest of the member's devices (ms), not the account row's creation stamp.
    db.execute(
        "UPDATE devices SET last_seen_at = 1234 WHERE device_id = 'd1'",
        [],
    )
    .unwrap();
    db.execute(
        "UPDATE devices SET last_seen_at = 999 WHERE device_id = 'd2'",
        [],
    )
    .unwrap();
    let seen = |who: &str| -> Option<i64> {
        db.query_row(ONE_SQL, params![who], |r| r.get("last_seen_ms"))
            .unwrap()
    };
    assert_eq!(seen("ayse"), Some(1234));
    assert_eq!(seen("bora"), None);
    assert!(
        db.query_row(ONE_SQL, params!["bot1"], |r| r.get::<_, String>("id"))
            .is_err(),
        "no bot"
    );
    let (total, cap): (i64, Option<i64>) = db
        .query_row(HEAD_SQL, [], |r| Ok((r.get("total")?, r.get("owner_cap")?)))
        .unwrap();
    assert_eq!((total, cap), (3, None));
}

/// The owner does not sit inside conversations: no figure here is about messages, a conversation
/// or a pair of members — and the route reads no table that holds such a thing.
#[test]
fn nothing_about_conversations_is_read() {
    let src = include_str!("member_usage.rs");
    let code = &src[src.find("macro_rules!").unwrap()..];
    for table in [
        "envelopes",
        "messages",
        "contact_grants",
        "delivery",
        "receipts",
        "group_members gm2",
    ] {
        assert!(!code.contains(table), "{table} is read");
    }
    assert!(code.contains("require_admin("), "admin or owner only");
}
