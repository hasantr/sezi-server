//! The storage ledger: every byte a member can make this server keep is charged to ONE member and
//! belongs to ONE class, and one ceiling per member holds across every class (Hasan, 2026-12-05:
//! "it is not only library uploads … other upload apps will come … users must not be able to fill
//! the server in any way").
//!
//! # Classes
//!
//! | class   | what                                                        | rows it is summed from |
//! |---------|-------------------------------------------------------------|------------------------|
//! | `chat`  | message attachments, a bot's documents — they go with the ack or the retention | `media_objects.uploader_id` |
//! | `files` | the group library, Drive, the own chat's kept files — kept until deleted | `room_library_objects.uploader_id` |
//! | `apps`  | whatever an app stores: plugin media (the piano's takes), the plugin code a group admin installs, the plugin log | `plugin_media_objects` and `plugin_code_objects` (`uploader_id`), `member_log_bytes.user_id` |
//! | `other` | the avatar slot                                             | `avatar_objects.user_id` |
//!
//! The server's OWN bytes — the app catalog's bundles, the instrument pack, both the owner's —
//! are charged to nobody ([`Charge::Server`]), and a blob moved between stores
//! (`storage/drain.rs`) is not a new charge ([`Charge::Moved`]).
//!
//! # Who pays: the uploader
//!
//! Always the member who sent the bytes, whatever room or space they went to. "The room pays" (the
//! library's R1) no longer holds for the member's ceiling; the per-room library cap and the server
//! total stay, at their own doors, as further bounds.
//!
//! # The ceilings
//!
//! - **Per member, every class together**: the owner's ceiling for THIS member
//!   (`member_storage_limits`, `PUT /admin/users/:id/storage`), else the server's
//!   (`server_settings.max_user_storage_bytes`), else [`DEFAULT_MEMBER_BYTES`] (10 GiB). The
//!   default is applied when read and never written, so a stored NULL means what it always meant.
//! - **The apps part of it**: the smaller of that and the owner's apps ceiling
//!   (`server_settings.max_member_apps_bytes`), else [`DEFAULT_MEMBER_APPS_BYTES`] (2 GiB), so an
//!   app can never take a member's whole space. `plugin_limits.rs` stays the per-app, per-room
//!   rule (512 MiB of plugin media, 64 MiB of plugin log per member per room by default); this is
//!   the member's total across rooms, which no per-room rule reaches (any member may open groups).
//!
//! # Atomic
//!
//! A door's charge is its row INSERT, conditioned in the SAME statement on [`fits_sql!`]: SQLite
//! runs one statement at a time, so of two uploads racing at the ceiling the second sees the
//! first's row and inserts nothing. A door that stores the blob first (no retention sweeps its
//! rows) deletes the blob again when its row is refused, so the store overshoots by the parts in
//! flight at most, never the ceiling. The pre-check before a body is read ([`refusal`]) only saves
//! reading bytes that would be refused.
//!
//! # Computed from rows
//!
//! What a member uses is summed from the rows above at every check, through an index on each
//! member column (0066, 0067) — no counter to drift, so every delete, expiry, retention sweep and
//! purge gives the bytes back the moment its row goes. (`user_storage` is still written for a
//! build that is gone back to; nothing here reads it.) The plugin log is the one class kept in a
//! room's Durable Object; `member_log_bytes` mirrors, per room, the DO's own count of what the
//! member keeps there, written at each append the DO accepts.
//!
//! # A new upload door
//!
//! Add a [`Door`] variant — its [`Door::class`] match does not compile until it names a class —,
//! pass `Charge::Member(door)` to `StorageRouter::put_new`, keep its rows in a table with the
//! member's id, add that table to the class's sum below, and condition its row INSERT on
//! `fits_sql!(<Class>, member, size)`. A byte stored in no table summed here is a byte no ceiling
//! sees.
//!
//! # Where (not yet)
//!
//! Every row already names its `store_id`. A member's OWN depot (`core/src/depot/`, storing nothing
//! yet) would be a backend row owned by that member; the sums here would then leave out rows whose
//! store is the member's own (`AND store_id NOT IN (SELECT store_id FROM storage_backends WHERE
//! owner_user_id = ?)`), so the class and the payer of a byte keep their meaning and only the
//! server's ceiling stops counting what the server does not hold.

use crate::d1util::d1_text;
use crate::storage::StorageClass;
use serde::Deserialize;
use worker::*;

/// A member's ceiling when the owner set none, every class together: 10 GiB — a phone's worth of
/// photos and voice notes and a personal Drive, far from what one member can do to a shared box.
pub const DEFAULT_MEMBER_BYTES: i64 = 10 * 1024 * 1024 * 1024;

/// The apps part of a member's ceiling when the owner set none: 2 GiB. Four rooms' worth of plugin
/// media at the per-room default (512 MiB), a fifth of the default ceiling — an app can use a
/// member's space, it cannot take all of it. A piano take is a few MB.
pub const DEFAULT_MEMBER_APPS_BYTES: i64 = 2 * 1024 * 1024 * 1024;

/// What a stored byte is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Chat,
    Files,
    Apps,
    Other,
}

impl Class {
    pub fn name(self) -> &'static str {
        match self {
            Class::Chat => "chat",
            Class::Files => "files",
            Class::Apps => "apps",
            Class::Other => "other",
        }
    }
}

/// Every way a member's BLOB comes to be stored. A new one names its class here to compile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Door {
    /// `POST /media/upload` — a message attachment.
    Media,
    /// A bot program's document (`bots/api_document.rs`), charged to the bot's account.
    BotDocument,
    /// `POST /plugin-media/:room/:id` — an app's media.
    PluginMedia,
    /// `PUT /plugin-blob/:room/:id` — an app's code, uploaded by a group admin.
    PluginCode,
    /// `PUT /room-library/:room/:id` — a library or Drive part.
    Library,
    /// `POST /media/avatar` — the one avatar slot.
    Avatar,
}

impl Door {
    pub fn class(self) -> Class {
        match self {
            Door::Media | Door::BotDocument => Class::Chat,
            Door::Library => Class::Files,
            Door::PluginMedia | Door::PluginCode => Class::Apps,
            Door::Avatar => Class::Other,
        }
    }

    fn placement(self) -> StorageClass {
        match self {
            Door::Media | Door::BotDocument | Door::Avatar => StorageClass::Media,
            Door::PluginMedia => StorageClass::PluginMedia,
            Door::PluginCode => StorageClass::PluginCode,
            Door::Library => StorageClass::Library,
        }
    }
}

/// The server's own bytes, named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerOwn {
    /// The owner's app catalog (`admin/app_catalog.rs`).
    AppCatalog,
    /// The owner's instrument pack (`instrument_pack.rs`).
    InstrumentPack,
}

/// Who a blob written to the store is charged to. `StorageRouter::put_new` takes one, so no byte
/// reaches a store without naming it. The member is the uploader its row records.
pub enum Charge {
    /// A member's bytes through this door.
    Member(Door),
    /// The server's own bytes — charged to nobody.
    Server(ServerOwn),
    /// A blob already charged on its row, moved to another store.
    Moved(StorageClass),
}

impl Charge {
    /// Where the router may place it.
    pub(crate) fn placement(self) -> StorageClass {
        match self {
            Charge::Member(door) => door.placement(),
            Charge::Server(ServerOwn::AppCatalog) => StorageClass::PluginCode,
            Charge::Server(ServerOwn::InstrumentPack) => StorageClass::Media,
            Charge::Moved(class) => class,
        }
    }
}

// ── SQL (exercised against the real migrations in ledger_tests.rs) ───────────────────────────

/// A member's `chat` bytes, the member bound at the placeholder given.
macro_rules! chat_used {
    ($m:literal) => {
        concat!("COALESCE((SELECT SUM(size_bytes) FROM media_objects WHERE uploader_id = ", $m, "), 0)")
    };
}
/// A member's `files` bytes.
macro_rules! files_used {
    ($m:literal) => {
        concat!("COALESCE((SELECT SUM(size_bytes) FROM room_library_objects WHERE uploader_id = ", $m, "), 0)")
    };
}
/// A member's `apps` bytes: plugin media, plugin code and the plugin log's mirror.
macro_rules! apps_used {
    ($m:literal) => {
        concat!(
            "(COALESCE((SELECT SUM(size_bytes) FROM plugin_media_objects WHERE uploader_id = ", $m, "), 0) + ",
            "COALESCE((SELECT SUM(size_bytes) FROM plugin_code_objects WHERE uploader_id = ", $m, "), 0) + ",
            "COALESCE((SELECT SUM(bytes) FROM member_log_bytes WHERE user_id = ", $m, "), 0))"
        )
    };
}
/// A member's `other` bytes: the avatar slot.
macro_rules! other_used {
    ($m:literal) => {
        concat!("COALESCE((SELECT size_bytes FROM avatar_objects WHERE user_id = ", $m, "), 0)")
    };
}
/// Everything a member holds.
macro_rules! used_sql {
    ($m:literal) => {
        concat!(
            "(", $crate::ledger::chat_used!($m), " + ", $crate::ledger::files_used!($m), " + ",
            $crate::ledger::apps_used!($m), " + ", $crate::ledger::other_used!($m), ")"
        )
    };
}
/// The member's ceiling in force (the literal is [`DEFAULT_MEMBER_BYTES`]; a test holds them equal).
macro_rules! ceiling_sql {
    ($m:literal) => {
        concat!(
            "COALESCE((SELECT total_bytes FROM member_storage_limits WHERE user_id = ", $m, "), ",
            "(SELECT max_user_storage_bytes FROM server_settings WHERE id = 1), 10737418240)"
        )
    };
}
/// The apps part of it (the literal is [`DEFAULT_MEMBER_APPS_BYTES`]).
macro_rules! apps_ceiling_sql {
    ($m:literal) => {
        concat!(
            "MIN(", $crate::ledger::ceiling_sql!($m), ", ",
            "COALESCE((SELECT max_member_apps_bytes FROM server_settings WHERE id = 1), 2147483648))"
        )
    };
}
/// "A charge of `$s` bytes of this class to member `$m` fits" — the condition a door's row INSERT
/// carries. One arm per class; a new class does not compile until it has one.
macro_rules! fits_sql {
    (Apps, $m:literal, $s:literal) => {
        concat!(
            "(", $crate::ledger::used_sql!($m), " + ", $s, " <= ", $crate::ledger::ceiling_sql!($m),
            " AND ", $crate::ledger::apps_used!($m), " + ", $s, " <= ",
            $crate::ledger::apps_ceiling_sql!($m), ")"
        )
    };
    (Chat, $m:literal, $s:literal) => {
        $crate::ledger::fits_sql!(@total $m, $s)
    };
    (Files, $m:literal, $s:literal) => {
        $crate::ledger::fits_sql!(@total $m, $s)
    };
    (Other, $m:literal, $s:literal) => {
        $crate::ledger::fits_sql!(@total $m, $s)
    };
    (@total $m:literal, $s:literal) => {
        concat!("(", $crate::ledger::used_sql!($m), " + ", $s, " <= ", $crate::ledger::ceiling_sql!($m), ")")
    };
}
pub(crate) use {apps_ceiling_sql, apps_used, ceiling_sql, chat_used, files_used, fits_sql, other_used, used_sql};

/// One member's ledger: every class and both ceilings in force. Bind: ?1 the member.
pub(crate) const MEMBER_SQL: &str = concat!(
    "SELECT ",
    chat_used!("?1"),
    " AS chat_bytes, ",
    files_used!("?1"),
    " AS files_bytes, ",
    apps_used!("?1"),
    " AS apps_bytes, ",
    other_used!("?1"),
    " AS other_bytes, ",
    ceiling_sql!("?1"),
    " AS ceiling_bytes, ",
    apps_ceiling_sql!("?1"),
    " AS apps_ceiling_bytes, ",
    "(SELECT total_bytes FROM member_storage_limits WHERE user_id = ?1) AS own_ceiling_bytes, ",
    "(SELECT max_user_storage_bytes FROM server_settings WHERE id = 1) AS owner_ceiling_bytes, ",
    "(SELECT max_member_apps_bytes FROM server_settings WHERE id = 1) AS owner_apps_ceiling_bytes"
);

/// Mirror what the room's plugin log holds of one member, as its Durable Object counted it after
/// an append it accepted. Binds: room, member, bytes, now.
pub(crate) const MIRROR_LOG_SQL: &str = "INSERT INTO member_log_bytes (room_id, user_id, bytes, updated_at) \
     VALUES (?1, ?2, ?3, ?4) ON CONFLICT(room_id, user_id) DO UPDATE SET \
       bytes = excluded.bytes, updated_at = excluded.updated_at";

/// Add one entry to the mirror, when the DO's answer did not say its count. Binds: room, member,
/// bytes, now.
pub(crate) const ADD_LOG_SQL: &str = "INSERT INTO member_log_bytes (room_id, user_id, bytes, updated_at) \
     VALUES (?1, ?2, ?3, ?4) ON CONFLICT(room_id, user_id) DO UPDATE SET \
       bytes = bytes + excluded.bytes, updated_at = excluded.updated_at";

/// One member's ledger, as [`MEMBER_SQL`] reads it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Usage {
    pub chat_bytes: i64,
    pub files_bytes: i64,
    pub apps_bytes: i64,
    pub other_bytes: i64,
    pub ceiling_bytes: i64,
    pub apps_ceiling_bytes: i64,
    /// The owner's ceiling for this member alone, if set.
    pub own_ceiling_bytes: Option<i64>,
    /// The owner's ceiling for every member, if set.
    pub owner_ceiling_bytes: Option<i64>,
    /// The owner's apps ceiling, if set.
    pub owner_apps_ceiling_bytes: Option<i64>,
}

/// Which ceiling refused a charge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ceiling {
    /// The member's, every class together.
    Member,
    /// The apps part of it.
    Apps,
}

/// A refused charge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    pub class: Class,
    pub ceiling: Ceiling,
    pub limit_bytes: i64,
}

impl Usage {
    pub fn used(&self) -> i64 {
        self.chat_bytes
            .saturating_add(self.files_bytes)
            .saturating_add(self.apps_bytes)
            .saturating_add(self.other_bytes)
    }

    /// Whether a charge of `size` bytes of `class` would break a ceiling — the same rule as
    /// [`fits_sql!`], for the pre-check and for wording a refused INSERT. An exact fit fits.
    pub fn refusal(&self, class: Class, size: i64) -> Option<Refusal> {
        if self.used().saturating_add(size) > self.ceiling_bytes {
            return Some(Refusal { class, ceiling: Ceiling::Member, limit_bytes: self.ceiling_bytes });
        }
        if class == Class::Apps && self.apps_bytes.saturating_add(size) > self.apps_ceiling_bytes {
            return Some(Refusal { class, ceiling: Ceiling::Apps, limit_bytes: self.apps_ceiling_bytes });
        }
        None
    }

    /// The member's own view (`GET /storage/me`) and the owner's per-member figures.
    pub fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "classes": {
                "chat": self.chat_bytes,
                "files": self.files_bytes,
                "apps": self.apps_bytes,
                "other": self.other_bytes,
            },
            "used_bytes": self.used(),
            "ceiling_bytes": self.ceiling_bytes,
            "apps_ceiling_bytes": self.apps_ceiling_bytes,
            "own_ceiling_bytes": self.own_ceiling_bytes,
            "owner_ceiling": self.owner_ceiling_bytes.is_some(),
            // What leaves by itself: message attachments go with their ack or the retention.
            // Everything else stays until it is deleted.
            "expiring_bytes": self.chat_bytes,
        })
    }
}

impl Refusal {
    /// `429 {"error":"quota_exceeded","scope":"user_storage","class":…,"ceiling":"member"|"apps",
    /// "limit_bytes":n}`. `scope` is what every app since 2026-12-05 reads ("your storage on this
    /// server is full"); `ceiling: apps` lets a newer one say "your app storage". Additive.
    pub fn body(&self) -> serde_json::Value {
        serde_json::json!({
            "error": "quota_exceeded",
            "scope": "user_storage",
            "class": self.class.name(),
            "ceiling": match self.ceiling {
                Ceiling::Member => "member",
                Ceiling::Apps => "apps",
            },
            "limit_bytes": self.limit_bytes,
        })
    }

    pub fn response(&self) -> Result<Response> {
        Ok(Response::from_json(&self.body())?.with_status(429))
    }
}

/// One member's ledger; `None` on a read error or with nothing to read.
pub async fn read(db: &D1Database, member: &str) -> Option<Usage> {
    match db.prepare(MEMBER_SQL).bind(&[d1_text(member)]) {
        Ok(stmt) => stmt.first::<Usage>(None).await.ok().flatten(),
        Err(_) => None,
    }
}

/// The pre-check a door makes before it reads a body, or the wording of an INSERT the ledger
/// refused: the refusal, if a charge of `size` bytes of `class` does not fit. Fail-open on a read
/// error — the conditional INSERT is the check that holds.
pub async fn refusal(db: &D1Database, member: &str, class: Class, size: i64) -> Option<Refusal> {
    read(db, member).await.and_then(|u| u.refusal(class, size))
}

/// The words for a row the ledger REFUSED (its conditional INSERT inserted nothing): the ceiling
/// it broke as read now — or, when a delete landed in between and nothing is broken any more, the
/// member's ceiling, which is what refused it a moment ago.
pub async fn refused(db: &D1Database, member: &str, class: Class, size: i64) -> Refusal {
    let usage = read(db, member).await;
    usage
        .as_ref()
        .and_then(|u| u.refusal(class, size))
        .unwrap_or(Refusal {
            class,
            ceiling: Ceiling::Member,
            limit_bytes: usage.map_or(DEFAULT_MEMBER_BYTES, |u| u.ceiling_bytes),
        })
}

#[cfg(test)]
#[path = "ledger_tests.rs"]
mod tests;
