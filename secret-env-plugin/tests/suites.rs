// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin through `busbar-plugin-test`'s secret suite (IF section 14): describe (D_SUGAR, D_REF_SCHEMA,
//! D_SCHEMA), open, resolve and close through the registry, with C-SUGAR's plugin arm (the `env` word is a
//! FILL shorthand that is also a `module:` alias) and C-SECRET-REF's plugin arm; then the migrate suite
//! (round 31), which opens the plugin's own 1.5.x settings shape and requires the canonical fixed point.
//! No `unsafe`, no raw back door: the linked static is the only thing the tests name.

use busbar_plugin_test::suites::{self, MigrateExpect};
use busbar_plugin_test::FakeNeeds;

const HIT: &str = "BUSBAR_SECRET_ENV_SUITE_HIT";
const VALUE: &[u8] = b"suite-secret-material";
/// A variable no environment sets: a reference well-formed for this plugin that names nothing, which the suite
/// requires to be REFUSED R_NOT_FOUND.
const ABSENT: &[u8] = br#"{"key":"BUSBAR_SECRET_ENV_SUITE_NO_SUCH_SECRET_7F3A"}"#;

#[test]
fn the_secret_suite_passes_over_the_linked_plugin() {
    std::env::set_var(HIT, std::str::from_utf8(VALUE).expect("ascii"));
    let reference = format!(r#"{{"key":"{HIT}"}}"#);
    suites::secret(
        &busbar_secret_env_plugin::PLUGIN,
        b"{}",
        FakeNeeds::new(),
        &[(reference.as_bytes(), VALUE)],
        &[ABSENT],
    );
    std::env::remove_var(HIT);
}

/// The 1.5.x instance settings (none, or an empty object) are already canonical: `open` answers no CONFIG, and
/// opening again changes nothing.
#[test]
fn the_migrate_suite_finds_the_1_5_x_settings_canonical() {
    suites::migrate(
        &busbar_secret_env_plugin::PLUGIN,
        b"{}",
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: None,
            core_cfg: &[],
        },
    );
}
