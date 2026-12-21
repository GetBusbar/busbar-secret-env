// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Droppable `kind: secret` cdylib plugin exporting `busbar_secret_env::PLUGIN`.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

pub use busbar_secret_env::PLUGIN;

// Export `busbar_plugin` only for the cdylib build; linked builds register `&PLUGIN` directly.
#[cfg(feature = "dropped-in")]
busbar_plugin_sdk::export!(busbar_secret_env::PLUGIN);
