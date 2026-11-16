// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `env` secret source as a droppable `kind: secret` plugin: the logic crate's plugin header, exported as
//! this image's one symbol, `busbar_plugin`.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

pub use busbar_secret_env::{DECLARES, NAME, PLUGIN};

// The exported symbol, behind `dropped-in` (the cdylib image only): a build that links this crate as a row
// registers `&PLUGIN` and carries no symbol (compiled in = dropped in, one table). `export!` is busbar-ffi's
// one macro; its single `#[unsafe(no_mangle)]` is the reviewed exemption (UNSAFE-MIN section 4.2).
#[cfg(feature = "dropped-in")]
busbar_plugin_abi::export!(busbar_secret_env::PLUGIN);
