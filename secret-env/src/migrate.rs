// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `env` source's own old-format knowledge (IF section 7.2, round 31), called from `open` and `check` only.
//!
//! 1.5.x's instance settings were an empty object: none, or `{}` (its schema said `maxProperties: 0`), and a
//! reference named its variable in the reference's own `settings.key`. The 1.5.x shape is therefore already the
//! current one: there is nothing to convert, `open` answers no CONFIG (the bag was canonical) and no CORE_CFG,
//! and the instance holds no data, so no marker is read and nothing newer can exist. What this module keeps is
//! the one judgment every load path shares: which settings the source opens with.

use busbar_plugin_abi::fail::{refused, Fail};
use std::collections::BTreeMap;

/// Judge the instance settings (`bytes` as core binds them: empty, or one JSON object).
///
/// # Errors
/// REFUSED R_CONFIG for a setting (naming it) or for bytes that are not one JSON object.
pub(crate) fn settle(bytes: &[u8]) -> Result<(), Fail> {
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(());
    }
    let Ok(bag) = sonic_rs::from_slice::<BTreeMap<String, sonic_rs::Value>>(bytes) else {
        return Err(Fail::refused_because(
            refused::R_CONFIG,
            "settings: must be a JSON object",
        ));
    };
    match bag.keys().next() {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn text(bytes: &[u8]) -> String {
        settle(bytes).expect_err("refused").text().to_owned()
    }

    /// None or an empty object opens the source; a setting is refused naming it, as are bytes that are not
    /// a JSON object.
    #[test]
    fn instance_settings_are_none_and_a_setting_is_refused_naming_it() {
        for ok in [&b""[..], b"{}", b" { } ", b"\n"] {
            assert!(settle(ok).is_ok(), "{ok:?}");
        }
        assert_eq!(
            text(br#"{"key":"X"}"#),
            "secret module 'env' takes no settings; remove settings.key (each reference names \
             its variable in its own settings.key)"
        );
        // Several settings: the first in byte order is the one named.
        for two in [&br#"{"b":1,"a":2}"#[..], br#"{"a":2,"b":1}"#] {
            assert_eq!(
                text(two),
                "secret module 'env' takes no settings; remove settings.a (each reference names \
                 its variable in its own settings.key)"
            );
        }
        for bad in [&b"[1]"[..], b"null", b"\"x\"", b"7", b"{", b"{} x"] {
            assert_eq!(text(bad), "settings: must be a JSON object", "{bad:?}");
            assert_eq!(settle(bad).expect_err("refused").code(), refused::R_CONFIG);
        }
    }
}
