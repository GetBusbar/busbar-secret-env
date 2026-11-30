// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Golden wire transcript test comparing every plugin crossing against `wire_golden.txt`,
//! plus a linked-image `describe` check for `D_RESOLVES_OFFLINE` (`0x0182`).

mod golden;

#[cfg(feature = "dropped-in")]
const REFS: [&[u8]; 8] = [
    br#"{"key":"BUSBAR_GOLDEN_ENV_SET"}"#,
    br#"{"key":"BUSBAR_GOLDEN_ENV_UNSET_7F3A"}"#,
    br#"{"key":"BUSBAR_GOLDEN_ENV_EMPTY"}"#,
    br#"{"key":" "}"#,
    br#"{"key":"A=B"}"#,
    br#"{"key":"X","other":1}"#,
    b"[1]",
    b"{}",
];

#[cfg(feature = "dropped-in")]
#[test]
fn the_wire_is_the_recorded_golden() {
    std::env::set_var("BUSBAR_GOLDEN_ENV_SET", "s3cret value");
    std::env::set_var("BUSBAR_GOLDEN_ENV_EMPTY", "");
    std::env::remove_var("BUSBAR_GOLDEN_ENV_UNSET_7F3A");
    let plugin = &busbar_secret_env::PLUGIN;
    let mut wire = golden::secret(plugin, b"{}", &REFS, |_| Vec::new());
    wire += &golden::secret(plugin, br#"{"var":"EXAMPLE"}"#, &[], |_| Vec::new());
    assert!(
        wire == std::hint::black_box(include_str!("wire_golden.txt")),
        "the wire moved; this image answers:\n<<<GOLDEN\n{wire}GOLDEN>>>"
    );
}

#[cfg(not(feature = "dropped-in"))]
#[test]
fn the_linked_image_declares_offline_resolution() {
    const D_RESOLVES_OFFLINE: u16 = 0x0182;
    let tags = golden::describe_tags(&busbar_secret_env::PLUGIN);
    assert!(
        tags.contains(&D_RESOLVES_OFFLINE),
        "linked image describe must include D_RESOLVES_OFFLINE (0x0182), got tags: {tags:#x?}"
    );
}
