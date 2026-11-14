// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE `env` SECRET SOURCE for busbar's `kind: secret` plugin family, on the secret kind's memory
//! ABI (`busbar_contract::abi::secret`): the logic and its door ([`door::door`]).

#![cfg_attr(not(test), forbid(unsafe_code))]
#![cfg_attr(test, deny(unsafe_code))]

use std::borrow::Cow;

use busbar_contract::abi::sdk::cred::Held;
use busbar_contract::secret::{SecretModuleError, SecretResult};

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
mod door;

/// The word config names this source by: its module alias and its reference sugar (`{ env: X }`).
pub(crate) const WORD: &str = "env";

/// The settings key the sugar's value lands under (`{ env: X }` → `settings.key`).
pub(crate) const KEY: &str = "key";

/// Where a reference names its value, as a refusal of instance settings says it (the SDK's
/// `takes_no_settings`, at `validate`, `open` and `refresh` alike).
pub(crate) const NAMES: &str = "variable in its own settings.key";

/// The plugin's name (the manifest name).
pub const NAME: &str = "busbar-secret-env";

/// The plugin's `declares` section (its `declares.json`): it reads only the process environment, so
/// it declares nothing.
pub const DECLARES: &str = include_str!("../declares.json");

/// Resolve `settings` (`{ key: VAR }`) to the variable's value, byte for byte, in a zeroizing
/// [`Held`] that reaches the host only through the SDK's `resolve` answer.
///
/// # Errors
/// INVALID for a missing, blank, `=`/NUL-containing or extra setting, a non-UTF-8 value or an
/// empty value; NOT_FOUND for an unset variable. No refusal carries the value: a name is shown
/// escaped, and a `key` is shown only up to its first `=` or NUL.
#[cfg(test)]
pub(crate) fn resolve(
    settings: &serde_json::Map<String, serde_json::Value>,
) -> SecretResult<Held<Vec<u8>>> {
    let var = reference_key(settings)?;
    resolve_variable(var)
}

/// The variable a reference's raw settings bytes name, judged exactly as
/// [`busbar_contract::abi::sdk::secret::settings_of`] then [`reference_key`] judge them.
///
/// The request path's shape, `{"key":"VAR"}`, is read straight off the bytes by serde_json's own
/// parser into a name borrowed from them: no map, no key or value `String`, nothing copied (an
/// escaped name is the one owned case). Every other shape (no settings, another key, a non-string
/// `key`, malformed JSON) takes the SDK's map and [`reference_key`] unchanged, so its answer and
/// refusal text are theirs, byte for byte.
///
/// # Errors
/// As [`settings_of`](busbar_contract::abi::sdk::secret::settings_of) and [`reference_key`].
pub(crate) fn reference(bytes: &[u8]) -> SecretResult<Cow<'_, str>> {
    if let Some(var) = sole_key(bytes) {
        checked_name(&var)?;
        return Ok(var);
    }
    let settings = busbar_contract::abi::sdk::secret::settings_of(bytes)?;
    reference_key(&settings).map(|var| Cow::Owned(var.to_owned()))
}

/// `bytes` as exactly one JSON object whose every member is `"key"` with a string value (the last
/// one when repeated, as serde_json's map keeps it): that string. `None` for any other input.
fn sole_key(bytes: &[u8]) -> Option<Cow<'_, str>> {
    use serde::de::{Deserializer as _, Error as _, MapAccess, Visitor};
    use std::fmt;

    /// A map key: whether it is exactly [`KEY`] (compared in place, never copied).
    struct IsKey;
    impl Visitor<'_> for IsKey {
        type Value = bool;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a string key")
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<bool, E> {
            Ok(v == KEY)
        }
    }
    impl<'de> serde::de::DeserializeSeed<'de> for IsKey {
        type Value = bool;
        fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<bool, D::Error> {
            d.deserialize_str(self)
        }
    }

    /// A string value, borrowed from the input when it holds no escape.
    struct Text;
    impl<'de> Visitor<'de> for Text {
        type Value = Cow<'de, str>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a string")
        }
        fn visit_borrowed_str<E: serde::de::Error>(self, v: &'de str) -> Result<Self::Value, E> {
            Ok(Cow::Borrowed(v))
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
            Ok(Cow::Owned(v.to_owned()))
        }
    }
    impl<'de> serde::de::DeserializeSeed<'de> for Text {
        type Value = Cow<'de, str>;
        fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
            d.deserialize_str(self)
        }
    }

    /// The object: every member `"key"` with a string, at least one.
    struct Sole;
    impl<'de> Visitor<'de> for Sole {
        type Value = Cow<'de, str>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an object naming only settings.key")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut var = None;
            while let Some(is_key) = map.next_key_seed(IsKey)? {
                if !is_key {
                    return Err(A::Error::custom("another setting"));
                }
                var = Some(map.next_value_seed(Text)?);
            }
            var.ok_or_else(|| A::Error::custom("no settings.key"))
        }
    }

    let mut de = serde_json::Deserializer::from_slice(bytes);
    let var = de.deserialize_map(Sole).ok()?;
    de.end().ok()?;
    Some(var)
}

pub(crate) fn reference_key(
    settings: &serde_json::Map<String, serde_json::Value>,
) -> SecretResult<&str> {
    if let Some(other) = settings.keys().find(|k| k.as_str() != KEY) {
        let other = other.escape_debug();
        return Err(SecretModuleError::invalid(format!(
            "secret module 'env' does not take settings.{other}; a reference names only \
             settings.key (fail-closed)"
        )));
    }
    let Some(var) = settings.get(KEY).and_then(|v| v.as_str()) else {
        return Err(missing_key());
    };
    checked_name(var)?;
    Ok(var)
}

/// `var` (a non-blank `settings.key`) as an environment variable name: no `=` or NUL.
fn checked_name(var: &str) -> SecretResult<()> {
    if var.trim().is_empty() {
        return Err(missing_key());
    }
    // `=` and NUL are ASCII, so a byte scan finds the same (char-boundary) index as `find`.
    if let Some(at) = var.bytes().position(|b| b == b'=' || b == 0) {
        let name = var[..at].escape_debug();
        let stop = if var[at..].starts_with('=') {
            "="
        } else {
            "\\0"
        };
        return Err(SecretModuleError::invalid(format!(
            "secret module 'env': settings.key '{name}{stop}...' is not a valid environment \
             variable name (contains '=' or NUL; fail-closed)"
        )));
    }
    Ok(())
}

/// The refusal of a reference with no (or a blank, or a non-string) `settings.key`.
fn missing_key() -> SecretModuleError {
    SecretModuleError::invalid(
        "secret module 'env' requires settings.key naming the environment variable \
         (e.g. `{ env: MY_VAR }` or `{ module: env, settings: { key: MY_VAR } }`)",
    )
}

pub(crate) fn resolve_variable(name: &str) -> SecretResult<Held<Vec<u8>>> {
    // Escaped only on a refusal: a resolve that succeeds never builds the shown name.
    let var = || name.escape_debug();
    let Some(value) = std::env::var_os(name) else {
        let var = var();
        return Err(SecretModuleError::not_found(format!(
            "secret env:{var} cannot resolve: environment variable '{var}' is unset"
        )));
    };
    let bytes = value.into_encoded_bytes();
    #[cfg(test)]
    wiping_tests::watch(&bytes);
    let text = std::str::from_utf8(&bytes).is_ok();
    let held = Held::new(bytes);
    if !text {
        let var = var();
        return Err(SecretModuleError::invalid(format!(
            "secret env:{var} cannot resolve: environment variable '{var}' is not valid UTF-8"
        )));
    }
    if held.is_empty() {
        let var = var();
        return Err(SecretModuleError::invalid(format!(
            "secret env:{var} resolved to an EMPTY value; a secret must be non-empty \
             (fail-closed)"
        )));
    }
    Ok(held)
}

#[cfg(test)]
#[path = "tests/lib_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/wiping_tests.rs"]
mod wiping_tests;

/// The plugin ABI entry and generated registration constant.
pub use door::{door, MACRO_DOOR};
