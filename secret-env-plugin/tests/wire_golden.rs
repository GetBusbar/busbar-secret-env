// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Golden wire transcript test comparing every plugin crossing against `wire_golden.txt`.

// Golden transcript matches the dropped-in image (without D_RESOLVES_OFFLINE).
#![cfg(feature = "dropped-in")]

mod golden;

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
