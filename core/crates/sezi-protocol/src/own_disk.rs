//! A member's own disk (an S3-compatible bucket: B2, MinIO, R2, Wasabi…) handed from one of MY
//! devices to my others (`kernel/own_disk/share.rs`).
//!
//! It is the most sensitive thing Sezi moves between devices: the access key and the secret of a
//! bucket the relay never sees. So it travels only as [`crate::inner::InnerMessage::OwnDiskShare`],
//! over self-Olm to my own devices, on the person's explicit act; it is a room-secret-class payload
//! for the bot choke points (`carries_room_secret`), never in a backup, and its `Debug` never
//! prints a key.

use serde::{Deserialize, Serialize};

/// One disk as it travels between my own devices — the registry entry of `crate::depot` (in the
/// app's core), field for field.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnDiskEntry {
    /// The id every library record that keeps its bytes there names (`LibraryRecord::depot`).
    pub id: String,
    pub label: String,
    pub endpoint: String,
    #[serde(default)]
    pub region: String,
    pub bucket: String,
    pub access_key: String,
    pub secret_key: String,
}

impl std::fmt::Debug for OwnDiskEntry {
    /// The keys are never printed — a frame logged by accident must not leak a bucket.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnDiskEntry")
            .field("id", &self.id)
            .field("label", &self.label)
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .finish_non_exhaustive()
    }
}

/// The longest field a shared entry may carry. Endpoints and keys are far shorter; the bound only
/// keeps a hostile frame from writing a megabyte into the registry.
pub const MAX_FIELD_CHARS: usize = 512;

impl OwnDiskEntry {
    /// Whether every field is one a registry entry may hold: an id of the depot alphabet, an
    /// `http(s)` endpoint, a bucket and both keys present, nothing too long or with a control
    /// character.
    pub fn is_well_formed(&self) -> bool {
        let fine = |s: &str| s.chars().count() <= MAX_FIELD_CHARS && !s.chars().any(char::is_control);
        valid_disk_id(&self.id)
            && [&self.label, &self.endpoint, &self.region, &self.bucket, &self.access_key, &self.secret_key]
                .iter()
                .all(|s| fine(s))
            && (self.endpoint.starts_with("https://") || self.endpoint.starts_with("http://"))
            && !self.bucket.trim_matches('/').is_empty()
            && !self.access_key.is_empty()
            && !self.secret_key.is_empty()
    }
}

/// A disk id: `[A-Za-z0-9_-]`, 1..=64 characters (the registry mints 16 hex digits).
pub fn valid_disk_id(id: &str) -> bool {
    (1..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry() -> OwnDiskEntry {
        OwnDiskEntry {
            id: "0a1b2c3d4e5f6071".into(),
            label: "Home NAS".into(),
            endpoint: "https://s3.example.com".into(),
            region: String::new(),
            bucket: "mine".into(),
            access_key: "AKIAEXAMPLE".into(),
            secret_key: "very-secret".into(),
        }
    }

    #[test]
    fn debug_never_prints_a_key() {
        let shown = format!("{:?}", entry());
        assert!(!shown.contains("AKIAEXAMPLE") && !shown.contains("very-secret"), "{shown}");
    }

    /// Never to a bot, never pairwise for a room, never a row on an older build.
    #[test]
    fn a_share_is_a_secret_of_mine_alone() {
        let m = crate::inner::InnerMessage::OwnDiskShare { disk: entry() };
        assert!(m.carries_room_secret());
        assert!(m.room_scope().is_none());
        assert!(m.is_invisible());
        let wire = String::from_utf8(m.encode()).unwrap();
        assert!(wire.contains(r#""kind":"own_disk_share""#), "{wire}");
    }

    #[test]
    fn a_shared_entry_is_checked_field_by_field() {
        assert!(entry().is_well_formed());
        let mut e = entry();
        e.endpoint = "file:///etc".into();
        assert!(!e.is_well_formed());
        let mut e = entry();
        e.secret_key.clear();
        assert!(!e.is_well_formed());
        let mut e = entry();
        e.id = "../x".into();
        assert!(!e.is_well_formed());
        let mut e = entry();
        e.label = "a\u{0}b".into();
        assert!(!e.is_well_formed());
    }
}
