// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Environment-variable secret source (`kind: secret`): resolves `{ env: VAR }` to the variable's raw UTF-8 bytes.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

use std::borrow::Cow;

use busbar_plugin_sdk::fail::refused;
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::secret::{Role, Secret, Sugar, Value};
use busbar_plugin_sdk::typed::{Ctx, Fail, Plugin};
use sonic_rs::JsonValueTrait;

const KEY: &str = "key";
const SETTINGS_SCHEMA: &str = include_str!("settings.schema.json");
const REF_SCHEMA: &str = include_str!("ref.schema.json");

/// Plugin crate name.
pub const NAME: &str = env!("CARGO_PKG_NAME");

/// Environment-variable secret source plugin.
#[derive(Debug)]
pub struct Env;

impl Plugin for Env {
    const SCHEMA: &'static str = SETTINGS_SCHEMA;

    fn open(_cx: Ctx<'_>, settings: &[u8]) -> Result<Self, Fail> {
        settle(settings).map(|()| Env)
    }
}

impl Secret for Env {
    type Pending = ();
    const REF_SCHEMA: &'static str = REF_SCHEMA;
    // Only statically linked builds may resolve offline; core refuses D_RESOLVES_OFFLINE on dropped-in images.
    const OFFLINE: bool = !cfg!(feature = "dropped-in");
    const SUGAR: Option<Sugar> = Some(Sugar {
        word: "env",
        key: KEY,
        shown: "VAR",
        names: "the environment variable name",
        role: Role::Fill,
        alias: true,
    });

    fn resolve(
        &self,
        _cx: Ctx<'_>,
        reference: &[u8],
        out: &mut Value<'_>,
    ) -> Result<Option<()>, Fail> {
        out.put(&resolve(reference)?)?;
        Ok(None)
    }
}

busbar_plugin_sdk::typed_plugin!(Secret, Env, former_names: "env");

fn members(bytes: &[u8]) -> Option<sonic_rs::Object> {
    if bytes == b"{}" || bytes.iter().all(u8::is_ascii_whitespace) {
        return Some(sonic_rs::Object::new());
    }
    sonic_rs::from_slice(bytes).ok()
}

// Validates empty instance settings, reporting the first unknown key in byte order.
fn settle(bytes: &[u8]) -> Result<(), Fail> {
    let Some(bag) = members(bytes) else {
        return Err(Fail::refused_because(
            refused::R_CONFIG,
            "settings: must be a JSON object",
        ));
    };
    match bag.iter().map(|(name, _)| name).min() {
        None => Ok(()),
        Some(first) => Err(Fail::refused_because(
            refused::R_CONFIG,
            format!(
                "secret module 'env' takes no settings; remove settings.{} (each reference names \
                 its variable in its own settings.key)",
                first.escape_debug()
            ),
        )),
    }
}

// Resolves settings.key to a zeroizing buffer without echoing secret values in refusals.
fn resolve(settings: &[u8]) -> Result<SecureVec, Fail> {
    // Fast path for unescaped compact {"key":"..."}; escaped strings use the full parser.
    if let Some(var) = settings
        .strip_prefix(br#"{"key":"#)
        .and_then(|value| value.strip_suffix(b"}"))
        .filter(|value| value.first() == Some(&b'"') && !value.contains(&b'\\'))
        .and_then(|value| sonic_rs::from_slice::<&str>(value).ok())
    {
        return resolve_variable(var);
    }
    let Some(members) = members(settings) else {
        return Err(invalid(
            "secret module 'env': a reference's settings must be one JSON object (fail-closed)",
        ));
    };
    // Track the last `key` and the lexicographically first unknown key.
    let (mut var, mut other) = (None, None::<&str>);
    for (name, value) in &members {
        if name == KEY {
            var = value.as_str();
        } else if other.is_none_or(|first| name < first) {
            other = Some(name);
        }
    }
    if let Some(other) = other {
        let other = other.escape_debug();
        return Err(invalid(format!(
            "secret module 'env' does not take settings.{other}; a reference names only \
             settings.key (fail-closed)"
        )));
    }
    let Some(var) = var else {
        return Err(missing_key());
    };
    resolve_variable(var)
}

// Reject blank names and `=`/NUL (looking up `A=B` can match inside `A`'s value; refusals truncate at the bad byte).
fn checked_name(var: &str) -> Result<(), Fail> {
    if var.trim_start().is_empty() {
        return Err(missing_key());
    }
    // `=` and NUL are ASCII, so the byte index is always a valid UTF-8 boundary.
    if let Some(at) = var.bytes().position(|b| matches!(b, b'=' | b'\0')) {
        let name = var[..at].escape_debug();
        let stop = if var.as_bytes()[at] == b'=' {
            "="
        } else {
            "\\0"
        };
        return Err(invalid(format!(
            "secret module 'env': settings.key '{name}{stop}...' is not a valid environment \
             variable name (contains '=' or NUL; fail-closed)"
        )));
    }
    Ok(())
}

fn invalid(text: impl Into<Cow<'static, str>>) -> Fail {
    Fail::refused_because(refused::R_INVALID, text)
}

fn missing_key() -> Fail {
    invalid(
        "secret module 'env' requires settings.key naming the environment variable \
         (e.g. `{ env: MY_VAR }` or `{ module: env, settings: { key: MY_VAR } }`)",
    )
}

fn resolve_variable(name: &str) -> Result<SecureVec, Fail> {
    checked_name(name)?;
    let cannot = |code, why: &str| {
        let var = name.escape_debug();
        Fail::refused_because(
            code,
            format!("secret env:{var} cannot resolve: environment variable '{var}' {why}"),
        )
    };
    let Some(value) = std::env::var_os(name) else {
        return Err(cannot(refused::R_NOT_FOUND, "is unset"));
    };
    // Adopt the OS allocation into SecureVec before validation so rejected values are still wiped on drop.
    let bytes = SecureVec::from(value.into_encoded_bytes());
    if std::str::from_utf8(&bytes).is_err() {
        return Err(cannot(refused::R_INVALID, "is not valid UTF-8"));
    }
    if bytes.is_empty() {
        let var = name.escape_debug();
        return Err(invalid(format!(
            "secret env:{var} resolved to an EMPTY value; a secret must be non-empty \
             (fail-closed)"
        )));
    }
    Ok(bytes)
}

#[cfg(test)]
#[path = "tests/lib_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/settings_schema_tests.rs"]
mod settings_schema_tests;
