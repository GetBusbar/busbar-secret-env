// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE `env` SECRET SOURCE for busbar's `kind: secret` plugin family, on the MIN-3 plugin interface
//! (`busbar_plugin_abi`, IF section 8.2): `{ env: VAR }` resolves to the variable's value, byte for byte.
//!
//! The plugin decides nothing core owns: caching, TTL, wiping the host's copy, audit and cycle checks are
//! custody's. What it states is declared in `describe`: the `env` shorthand (D_SUGAR), the instance schema
//! (D_SCHEMA) and the schema of one reference (D_REF_SCHEMA), which core's binder judges at `--validate`, boot
//! and apply with no plugin call (1.5.x's `check` slot is gone).

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

use std::borrow::Cow;

use busbar_plugin_abi::fail::{refused, Fail};
use busbar_plugin_abi::host::Host;
use busbar_plugin_abi::need::ChainBytes;
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{record_size, tag, Full, Records, Reply, Writer};
use busbar_plugin_abi::secure::SecureVec;
use busbar_plugin_abi::{secret, Secret};
use sonic_rs::JsonValueTrait;

/// The settings key the shorthand's value lands under (`{ env: X }` -> `settings.key`).
const KEY: &str = "key";

/// D_SCHEMA: the instance settings. None, or an empty object.
const SETTINGS_SCHEMA: &str = include_str!("settings.schema.json");

/// D_REF_SCHEMA: one reference's `settings`, exactly 1.5.x's `check` rules (the one allowed key, a non-blank
/// name with no `=` and no NUL).
const REF_SCHEMA: &str = include_str!("ref.schema.json");

/// The plugin's `declares` section (its `declares.json`): it reads only the process environment, so it
/// declares nothing.
pub const DECLARES: &str = include_str!("../declares.json");

/// The plugin's name (the manifest name).
pub const NAME: &str = env!("CARGO_PKG_NAME");

/// The plugin: the source holds nothing, the environment is the process's.
#[derive(Debug)]
pub struct Env;

impl Open for Env {
    /// The 1.5.x settings are the current ones (see `settle`): judge them and serve.
    async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        config.with(settle)?;
        Ok(Env)
    }

    /// Instance settings only: the source dials nothing, so it states no endpoint.
    fn check(_h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        settle(config)
    }

    fn describe(d: &mut Describe<'_>) {
        d.schema(SETTINGS_SCHEMA);
        d.item_text(secret::tag::D_REF_SCHEMA, REF_SCHEMA);
        // No operator instance settings and no network: core may resolve its references at `--validate`. Only
        // the image compiled into busbar may state it; core refuses a dropped-in image that does
        // (`describe.resolves_offline`), so the `dropped-in` build leaves it out.
        #[cfg(not(feature = "dropped-in"))]
        secret::resolves_offline(d);
        // `{ env: VAR }`: the word (also the `module:` alias), the settings key its value lands under, the
        // shown placeholder, and what a refusal calls the value.
        secret::sugar(
            d,
            secret::SUGAR_ROLE_FILL,
            secret::SUGAR_ALIAS,
            "env",
            KEY,
            "VAR",
            "the environment variable name",
        );
    }
}

impl Secret for Env {
    /// `reference` is the reference's `settings` (`{"key":"VAR"}`): VALUE with the variable's bytes.
    async fn resolve(&self, _h: &'static Host, reference: ChainBytes) -> Result<Reply, Fail> {
        reference.with(|request| value_reply(&resolve(settings(request))?))
    }
}

busbar_plugin_abi::plugin!(Secret, Env, former_names: "env");

/// The members of the one JSON object in `bytes`, treating blank input as an empty object.
fn members(bytes: &[u8]) -> Option<sonic_rs::Object> {
    if bytes == b"{}" || bytes.iter().all(u8::is_ascii_whitespace) {
        return Some(sonic_rs::Object::new());
    }
    sonic_rs::from_slice(bytes).ok()
}

/// Judge the instance settings (`bytes` as core binds them: empty, or one JSON object), for `open` and `check`.
///
/// This is also the source's whole migration (IF section 7.2, round 31). 1.5.x's instance settings were none,
/// or `{}`, and a reference named its variable in its own `settings.key`: already the current shape. So there
/// is nothing to convert, `open` answers no CONFIG and no CORE_CFG, and the instance holds no data, so no
/// marker is read and nothing newer can exist.
///
/// # Errors
/// REFUSED R_CONFIG for a setting (naming the first in byte order) or for bytes that are not one JSON object.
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

/// The reference's `settings` object inside a resolve request: the request is one CONFIG record whose body is
/// the object (IF 8.2, the loader's `encode_reference`), not the bare object. No leading CONFIG record is no
/// settings at all, which [`resolve`] refuses (fail-closed).
fn settings(request: &[u8]) -> &[u8] {
    Records::new(request)
        .next()
        .and_then(Result::ok)
        .filter(|rec| rec.tag == tag::CONFIG)
        .map_or(&b""[..], |rec| rec.body)
}

/// The one VALUE record the host copies out and wipes. The Reply is sized up front, so it never grows (a growth
/// would leave an unwiped copy behind).
///
/// # Errors
/// FAILED F_LIMIT when the value passes the Reply cap.
fn value_reply(value: &[u8]) -> Result<Reply, Fail> {
    let mut reply = Reply::with_capacity(record_size(value.len()).ok_or(Full)?);
    reply.put(secret::tag::VALUE, value)?;
    Ok(reply)
}

/// Resolve a reference's `settings` bytes to the named variable's value, byte for byte, in a wiped buffer.
///
/// # Errors
/// R_INVALID for a missing, blank, `=`/NUL-containing or extra setting, a non-UTF-8 value or an empty value;
/// R_NOT_FOUND for an unset variable. No refusal carries the value: a name is shown escaped, and a `key` is
/// shown only up to its first `=` or NUL.
fn resolve(settings: &[u8]) -> Result<SecureVec, Fail> {
    // Borrow the name from the compact one-member object. Skip escaped strings so only the
    // full parser decodes them. The string parser rejects extra members and invalid strings.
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
    // One pass: the variable (`key`, as last written) and the first other setting in byte order.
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

/// `var` (a `settings.key`) as an environment variable name: not blank, and no `=` or NUL (a lookup of `A=B`
/// would answer with what follows `B=` in the value of `A`).
fn checked_name(var: &str) -> Result<(), Fail> {
    if var.trim_start().is_empty() {
        return Err(missing_key());
    }
    // `=` and NUL are ASCII, so a byte scan finds the same (char-boundary) index as `find`.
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

/// The refusal of a reference with no (or a blank, or a non-string) `settings.key`.
fn missing_key() -> Fail {
    invalid(
        "secret module 'env' requires settings.key naming the environment variable \
         (e.g. `{ env: MY_VAR }` or `{ module: env, settings: { key: MY_VAR } }`)",
    )
}

/// The value of the variable `name`, byte for byte, in a buffer that wipes itself as it drops (also on a
/// refusal, so a refused value is wiped too).
fn resolve_variable(name: &str) -> Result<SecureVec, Fail> {
    checked_name(name)?;
    // The name is escaped only on a refusal: a resolve that succeeds never builds the shown name.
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
    // The OS returns a complete allocation; adopt it before validation, without growing it.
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
