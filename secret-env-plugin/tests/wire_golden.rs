// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin's wire, byte for byte: the golden transcript (`wire_golden.txt`) of every crossing core makes into this
//! image (describe, check, open, every resolve: a value, every refusal) was recorded from the image before its port
//! to the typed interface, and the image must answer exactly it. A changed byte fails here with the transcript.

// The transcript is the dropped-in image's: the linked row also states D_RESOLVES_OFFLINE (`secret-env` `Secret::OFFLINE`),
// so the golden holds only with `--features dropped-in` (CI tests `--all-features`).
#![cfg(feature = "dropped-in")]

mod golden;

/// One reference per answer the source gives.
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
