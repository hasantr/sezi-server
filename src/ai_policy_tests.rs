//! The owner's AI word against the real schema.

use super::*;

fn stored(db: &rusqlite::Connection) -> Option<String> {
    db.query_row(READ_SQL, [], |r| r.get(0)).ok()
}

#[test]
fn a_server_that_never_said_anything_allows() {
    let db = crate::test_schema::full_schema();
    assert_eq!(stored(&db), None);
    assert_eq!(word_of(stored(&db).as_deref()), ALLOWED);
}

#[test]
fn the_owners_word_is_kept_and_taken_back_in_one_row() {
    let db = crate::test_schema::full_schema();
    db.execute(WRITE_SQL, rusqlite::params![KEY, FORBIDDEN, 1]).unwrap();
    assert_eq!(word_of(stored(&db).as_deref()), FORBIDDEN);
    db.execute(WRITE_SQL, rusqlite::params![KEY, ALLOWED, 2]).unwrap();
    assert_eq!(word_of(stored(&db).as_deref()), ALLOWED);
    let rows: i64 = db
        .query_row("SELECT COUNT(*) FROM server_config WHERE key = ?", [KEY], |r| r.get(0))
        .unwrap();
    assert_eq!(rows, 1);
}

#[test]
fn only_the_word_forbidden_forbids() {
    for word in ["", "Forbidden", "off", "true", "allowed", "deny"] {
        assert_eq!(word_of(Some(word)), ALLOWED, "{word:?}");
    }
    assert_eq!(word_of(Some("forbidden")), FORBIDDEN);
}

#[test]
fn a_write_takes_the_two_words_and_nothing_else() {
    assert_eq!(parse_write("forbidden"), Some(FORBIDDEN));
    assert_eq!(parse_write("allowed"), Some(ALLOWED));
    for word in ["", "off", "FORBIDDEN", "open"] {
        assert_eq!(parse_write(word), None, "{word:?}");
    }
}

/// The read's key is spelled inside its SQL; hold it to the constant the write binds.
#[test]
fn the_read_and_the_write_name_one_key() {
    assert!(READ_SQL.contains(&format!("'{KEY}'")));
}
