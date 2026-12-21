// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies `dropped-in` forwards to `busbar-secret-env/dropped-in` so cdylib builds omit `D_RESOLVES_OFFLINE`.

#[test]
fn the_dropped_in_feature_reaches_the_logic_crate() {
    let manifest = include_str!("../Cargo.toml");
    let line = manifest
        .lines()
        .find(|l| l.trim_start().starts_with("dropped-in ="))
        .expect("the plugin manifest declares the dropped-in feature");
    assert!(
        line.contains("\"busbar-secret-env/dropped-in\""),
        "dropped-in must forward busbar-secret-env/dropped-in: {line}"
    );
}
