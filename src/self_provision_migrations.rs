//! The embedded migration list of `self_provision.rs`, in its own file so the list can grow without
//! pushing that file past the size ceiling (AGENTS.md). Moved as it was.

// ORDERED and HAND-MAINTAINED (a deliberately simple choice over a build script): when
// you add a migrations/NNNN_*.sql you must add a line here too. The
// `the_migrations_list_matches_the_folder` unit test catches the omission right after
// compiling — cargo test reads the directory and compares it against this list.
pub(super) const MIGRATIONS: &[(&str, &str)] = &[
    ("0001_init", include_str!("../migrations/0001_init.sql")),
    (
        "0002_push_tokens",
        include_str!("../migrations/0002_push_tokens.sql"),
    ),
    (
        "0003_admin_and_settings",
        include_str!("../migrations/0003_admin_and_settings.sql"),
    ),
    (
        "0004_owner_and_invite_tracking",
        include_str!("../migrations/0004_owner_and_invite_tracking.sql"),
    ),
    (
        "0005_retention",
        include_str!("../migrations/0005_retention.sql"),
    ),
    ("0006_groups", include_str!("../migrations/0006_groups.sql")),
    (
        "0007_group_settings",
        include_str!("../migrations/0007_group_settings.sql"),
    ),
    (
        "0008_group_join_consent",
        include_str!("../migrations/0008_group_join_consent.sql"),
    ),
    (
        "0009_turn_usage",
        include_str!("../migrations/0009_turn_usage.sql"),
    ),
    (
        "0010_message_retention",
        include_str!("../migrations/0010_message_retention.sql"),
    ),
    (
        "0011_devices",
        include_str!("../migrations/0011_devices.sql"),
    ),
    (
        "0012_device_addressing_s1",
        include_str!("../migrations/0012_device_addressing_s1.sql"),
    ),
    (
        "0013_device_otk_cut",
        include_str!("../migrations/0013_device_otk_cut.sql"),
    ),
    (
        "0014_device_link",
        include_str!("../migrations/0014_device_link.sql"),
    ),
    (
        "0015_signed_prekeys_device_pk",
        include_str!("../migrations/0015_signed_prekeys_device_pk.sql"),
    ),
    (
        "0016_otk_device_unique",
        include_str!("../migrations/0016_otk_device_unique.sql"),
    ),
    (
        "0017_device_list_highwater",
        include_str!("../migrations/0017_device_list_highwater.sql"),
    ),
    (
        "0018_one_owner",
        include_str!("../migrations/0018_one_owner.sql"),
    ),
    (
        "0019_plugin_epoch_floor",
        include_str!("../migrations/0019_plugin_epoch_floor.sql"),
    ),
    (
        "0020_push_wake_debounce",
        include_str!("../migrations/0020_push_wake_debounce.sql"),
    ),
    (
        "0021_fanout_retry",
        include_str!("../migrations/0021_fanout_retry.sql"),
    ),
    ("0022_quotas", include_str!("../migrations/0022_quotas.sql")),
    (
        "0023_quota_caps",
        include_str!("../migrations/0023_quota_caps.sql"),
    ),
    (
        "0024_cf_config",
        include_str!("../migrations/0024_cf_config.sql"),
    ),
    (
        "0025_server_config",
        include_str!("../migrations/0025_server_config.sql"),
    ),
    (
        "0026_plugin_media",
        include_str!("../migrations/0026_plugin_media.sql"),
    ),
    (
        "0027_server_plugin_policy",
        include_str!("../migrations/0027_server_plugin_policy.sql"),
    ),
    (
        "0028_storage_backends",
        include_str!("../migrations/0028_storage_backends.sql"),
    ),
    (
        "0029_media_scope",
        include_str!("../migrations/0029_media_scope.sql"),
    ),
    (
        "0030_delete_window",
        include_str!("../migrations/0030_delete_window.sql"),
    ),
    (
        "0031_invite_attributions",
        include_str!("../migrations/0031_invite_attributions.sql"),
    ),
    (
        "0032_contacts_directory_v2",
        include_str!("../migrations/0032_contacts_directory_v2.sql"),
    ),
    (
        "0033_contact_qr_v2",
        include_str!("../migrations/0033_contact_qr_v2.sql"),
    ),
    (
        "0034_membership_cleanup_outbox",
        include_str!("../migrations/0034_membership_cleanup_outbox.sql"),
    ),
    (
        "0035_avatar_objects",
        include_str!("../migrations/0035_avatar_objects.sql"),
    ),
    (
        "0036_silent_push",
        include_str!("../migrations/0036_silent_push.sql"),
    ),
    (
        "0037_device_last_seen",
        include_str!("../migrations/0037_device_last_seen.sql"),
    ),
    (
        "0038_instrument_pack",
        include_str!("../migrations/0038_instrument_pack.sql"),
    ),
    (
        "0039_genesis_claim",
        include_str!("../migrations/0039_genesis_claim.sql"),
    ),
    (
        "0040_room_library",
        include_str!("../migrations/0040_room_library.sql"),
    ),
    (
        "0041_library_store_pin",
        include_str!("../migrations/0041_library_store_pin.sql"),
    ),
    (
        "0042_class_invites",
        include_str!("../migrations/0042_class_invites.sql"),
    ),
    (
        "0043_invite_codes",
        include_str!("../migrations/0043_invite_codes.sql"),
    ),
    (
        "0044_group_join_requests",
        include_str!("../migrations/0044_group_join_requests.sql"),
    ),
    (
        "0045_fanout_retry_members",
        include_str!("../migrations/0045_fanout_retry_members.sql"),
    ),
    (
        "0046_push_tokens_of_revoked_devices",
        include_str!("../migrations/0046_push_tokens_of_revoked_devices.sql"),
    ),
    ("0047_door_misses", include_str!("../migrations/0047_door_misses.sql")),
    ("0048_push_token_routes", include_str!("../migrations/0048_push_token_routes.sql")),
    ("0049_sfu", include_str!("../migrations/0049_sfu.sql")),
    ("0050_bots", include_str!("../migrations/0050_bots.sql")),
    ("0051_push_wake_style", include_str!("../migrations/0051_push_wake_style.sql")),
    ("0052_bot_builtin", include_str!("../migrations/0052_bot_builtin.sql")),
    ("0053_group_bots", include_str!("../migrations/0053_group_bots.sql")),
    ("0054_bot_ai_geo", include_str!("../migrations/0054_bot_ai_geo.sql")),
    ("0055_device_takeover", include_str!("../migrations/0055_device_takeover.sql")),
    ("0056_push_wake_channel", include_str!("../migrations/0056_push_wake_channel.sql")),
    ("0057_registration_receipts", include_str!("../migrations/0057_registration_receipts.sql")),
    ("0058_server_update_requests", include_str!("../migrations/0058_server_update_requests.sql")),
    ("0059_plugin_allowlist", include_str!("../migrations/0059_plugin_allowlist.sql")),
    ("0060_app_catalog", include_str!("../migrations/0060_app_catalog.sql")),
    ("0061_bot_app", include_str!("../migrations/0061_bot_app.sql")),
    ("0062_drive_spaces", include_str!("../migrations/0062_drive_spaces.sql")),
    ("0063_room_library_disk", include_str!("../migrations/0063_room_library_disk.sql")),
    ("0064_bot_commands", include_str!("../migrations/0064_bot_commands.sql")),
    ("0065_sfu_session_bounds", include_str!("../migrations/0065_sfu_session_bounds.sql")),
    ("0066_library_uploader_index", include_str!("../migrations/0066_library_uploader_index.sql")),
    ("0067_storage_ledger", include_str!("../migrations/0067_storage_ledger.sql")),
];
