// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `env` secret source as a droppable `kind: secret` plugin: the logic crate re-exported whole,
//! and its door exported as this image's one symbol, `busbar_plugin_door`.

#![deny(unsafe_code)]

pub use busbar_secret_env::{door, DECLARES, MACRO_DOOR, NAME};

/// The exported door, behind `dropped-in` (the cdylib build only): the macro's `#[no_mangle]` symbol is
/// the one `unsafe` exemption.
#[cfg(feature = "dropped-in")]
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
#[expect(
    unsafe_code,
    reason = "boot: export_door! emits the one #[no_mangle] symbol"
)]
mod exported {
    busbar_contract::export_door!(busbar_secret_env::door);
}
