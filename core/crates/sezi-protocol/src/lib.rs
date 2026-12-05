//! The Sezi wire format.

pub mod activity_batch;
pub mod bots;
pub mod client_level;
pub mod devices;
pub mod edit;
pub mod envelope;
pub mod history_page;
pub mod indirect;
pub mod inner;
pub mod link_card;
/// Live location: the durations, the window, last-writer-wins and the send rate (`kernel/live_location.rs`).
pub mod live_location;
/// What a new device signs while it polls `link-status` (CRY-1: tagged, never the raw code).
pub mod link_proof;
pub mod media_id;
pub mod media_meta;
pub mod mentions;
/// A member's own disk, handed between my own devices (`kernel/own_disk/share.rs`).
pub mod own_disk;
/// The framed payload: deflated when it pays, padded to a bucket (`kernel/olm_frame.rs`).
pub mod payload_frame;
/// Pinned messages: the cap, the durations, expiry and last-writer-wins (`kernel/message_pins.rs`).
pub mod pin;
pub mod reaction;
/// Scheduled messages: the one-time-key seal the relay holds and releases (`kernel/scheduled/`).
pub mod scheduled;
pub mod reply;
pub mod sticker;
pub mod takeover;
pub mod plugin_log;
