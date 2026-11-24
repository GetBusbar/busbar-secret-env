// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `env` source's fail-closed branches and precise source diagnostics, judged on the plugin's own
//! logic (reference reading, variable lookup, the VALUE answer). The describe, open and resolve entries
//! run in CI through `testing/conformance/cases.toml` (busbar-plugin-conformance from busbar-release's runner, over the built image).

use super::*;
use busbar_plugin_sdk::fail::refused;
use std::sync::atomic::{AtomicU64, Ordering};

/// A process-unique variable name, so parallel tests never share one.
fn unique(tag: &str) -> String {
    static CTR: AtomicU64 = AtomicU64::new(0);
    format!(
        "BUSBAR_SECRET_ENV_T_{tag}_{}_{}",
        std::process::id(),
        CTR.fetch_add(1, Ordering::SeqCst)
    )
}

/// A reference's settings bytes naming `var`.
fn key(var: &str) -> Vec<u8> {
    format!(
        r#"{{"key":{}}}"#,
        serde_json::to_string(var).expect("a string encodes")
    )
    .into_bytes()
}

/// The refusal of `resolved`, which must be one.
fn refusal<T>(resolved: Result<T, busbar_plugin_sdk::fail::Fail>) -> busbar_plugin_sdk::fail::Fail {
    match resolved {
        Ok(_) => panic!("expected a refusal"),
        Err(fail) => fail,
    }
}

#[test]
fn a_set_variable_resolves_byte_for_byte_untrimmed() {
    let var = unique("SET");
    std::env::set_var(&var, "  v\n");
    let value: busbar_plugin_sdk::secure::SecureVec = resolve(&key(&var)).expect("resolves");
    assert_eq!(&value[..], b"  v\n");
    std::env::remove_var(&var);
}

#[test]
fn an_unset_variable_is_not_found_naming_it() {
    let var = unique("UNSET");
    let fail = refusal(resolve(&key(&var)));
    assert_eq!(fail.code(), refused::R_NOT_FOUND);
    assert_eq!(
        fail.text(),
        format!("secret env:{var} cannot resolve: environment variable '{var}' is unset")
    );
}

/// A multi-byte UTF-8 value is valid text: it resolves byte for byte, not refused as mis-encoded.
#[test]
fn a_non_ascii_utf8_value_resolves_byte_for_byte() {
    let var = unique("NONASCII");
    std::env::set_var(&var, "p\u{e4}ssw\u{f6}rd-\u{1f511}");
    let resolved = resolve(&key(&var));
    std::env::remove_var(&var);
    assert_eq!(
        &resolved.expect("resolves")[..],
        "p\u{e4}ssw\u{f6}rd-\u{1f511}".as_bytes()
    );
}

/// 1.5.5's `env` source refused only an EMPTY value; a whitespace-only value resolved, byte for byte,
/// and still does.
#[test]
fn an_empty_value_is_refused_and_a_blank_one_resolves_as_in_1_5_5() {
    let (empty, blank) = (unique("EMPTY"), unique("BLANK"));
    std::env::set_var(&empty, "");
    std::env::set_var(&blank, " \t ");
    let fail = refusal(resolve(&key(&empty)));
    assert_eq!(fail.code(), refused::R_INVALID);
    assert_eq!(
        fail.text(),
        format!("secret env:{empty} resolved to an EMPTY value; a secret must be non-empty (fail-closed)")
    );
    assert_eq!(&resolve(&key(&blank)).expect("resolves")[..], b" \t ");
    std::env::remove_var(&empty);
    std::env::remove_var(&blank);
}

/// A present value with invalid encoding is distinct from an absent variable, and its bytes never
/// enter the refusal.
#[cfg(unix)]
#[test]
fn a_mis_encoded_value_names_its_encoding_error_and_is_not_quoted() {
    use std::os::unix::ffi::OsStrExt;
    let var = unique("NOTUTF8");
    std::env::set_var(&var, std::ffi::OsStr::from_bytes(b"ab\xffcd"));
    let fail = refusal(resolve(&key(&var)));
    assert_eq!(fail.code(), refused::R_INVALID);
    assert_eq!(
        fail.text(),
        format!("secret env:{var} cannot resolve: environment variable '{var}' is not valid UTF-8")
    );
    std::env::remove_var(&var);
}

const MISSING_KEY: &str =
    "secret module 'env' requires settings.key naming the environment variable \
     (e.g. `{ env: MY_VAR }` or `{ module: env, settings: { key: MY_VAR } }`)";

#[test]
fn a_missing_or_blank_key_is_invalid() {
    for settings in [
        &b"{}"[..],
        &b""[..],
        br#"{"key":"  "}"#,
        br#"{"key":"\t\n"}"#,
        // codeaudit round 1: Unicode whitespace is blank too (raw, and as JSON escapes), never looked up.
        "{\"key\":\"\u{a0}\u{3000}\"}".as_bytes(),
        br#"{"key":"\u00a0\u3000"}"#,
        "{\"key\":\"\u{85}\"}".as_bytes(),
        br#"{"key":"\u0085"}"#,
    ] {
        let fail = refusal(resolve(settings));
        assert_eq!(fail.code(), refused::R_INVALID);
        assert_eq!(fail.text(), MISSING_KEY);
    }
}

/// 1.5.5 read the key with `.as_str()`, so a `key` that is not a JSON string is refused with the same
/// text as a missing one.
#[test]
fn a_non_string_key_is_invalid_as_in_1_5_5() {
    for settings in [
        &br#"{"key":5}"#[..],
        br#"{"key":true}"#,
        br#"{"key":null}"#,
        br#"{"key":["A"]}"#,
        br#"{"key":{"X":"Y"}}"#,
    ] {
        let fail = refusal(resolve(settings));
        assert_eq!(fail.code(), refused::R_INVALID);
        assert_eq!(fail.text(), MISSING_KEY);
    }
}

/// 1.5.5 passed the key to `std::env::var` untrimmed: a padded key does not find the variable and the
/// "is unset" text names the padded key.
#[test]
fn a_key_is_not_trimmed_as_in_1_5_5() {
    let var = unique("PADDED");
    std::env::set_var(&var, "v");
    let padded = format!(" {var} ");
    let fail = refusal(resolve(&key(&padded)));
    assert_eq!(fail.code(), refused::R_NOT_FOUND);
    assert_eq!(
        fail.text(),
        format!("secret env:{padded} cannot resolve: environment variable '{padded}' is unset")
    );
    std::env::remove_var(&var);
}

/// A key that is not a valid variable name (a NUL byte or `=`) is refused INVALID, never looked up (a
/// lookup could match another variable's prefix), and never panics.
#[test]
fn a_key_with_nul_or_equals_is_invalid_not_a_panic() {
    for (k, shown) in [("A\u{0}B", "A\\0..."), ("A=B", "A=...")] {
        let fail = refusal(resolve(&key(k)));
        assert_eq!(fail.code(), refused::R_INVALID);
        assert_eq!(
            fail.text(),
            format!(
                "secret module 'env': settings.key '{shown}' is not a valid environment variable \
                 name (contains '=' or NUL; fail-closed)"
            )
        );
    }
}

/// A reference names its variable and nothing else: any other setting (a typo, a key meant for another
/// source) is refused naming it, ahead of a missing or blank key.
#[test]
fn a_reference_naming_another_setting_is_invalid_naming_it() {
    for (settings, extra) in [
        (&br#"{"key":"X","path":"/x"}"#[..], "path"),
        (br#"{"kye":"X"}"#, "kye"),
        (br#"{"key":"  ","path":"/x"}"#, "path"),
        (br#"{"name":"X"}"#, "name"),
    ] {
        let fail = refusal(resolve(settings));
        assert_eq!(fail.code(), refused::R_INVALID);
        assert_eq!(
            fail.text(),
            format!(
                "secret module 'env' does not take settings.{extra}; a reference names only \
                 settings.key (fail-closed)"
            )
        );
    }
}

#[test]
fn a_key_containing_equals_is_refused_not_resolved_as_another_variable() {
    let var = unique("EQ");
    std::env::set_var(&var, "user=x");
    let fail = refusal(resolve(&key(&format!("{var}=user"))));
    assert_eq!(fail.code(), refused::R_INVALID);
    assert!(!fail.text().contains('x'), "{}", fail.text());
    assert!(!fail.text().contains("user"), "{}", fail.text());
    std::env::remove_var(&var);
}

/// A pasted `NAME=value` line in place of a name: the refusal names the variable part only, so the value
/// (the secret) never reaches the config error or the log.
#[test]
fn a_pasted_assignment_is_refused_without_echoing_its_value() {
    let fail = refusal(resolve(&key("API_KEY=sk-live-0123456789")));
    assert_eq!(fail.code(), refused::R_INVALID);
    assert!(!fail.text().contains("sk-live"), "{}", fail.text());
    assert!(fail.text().contains("'API_KEY=...'"), "{}", fail.text());
}

/// A name carrying line breaks is escaped in every refusal, so the text stays one line.
#[test]
fn names_with_line_breaks_are_escaped_in_every_refusal() {
    let unset = format!("{}\n\nZ", unique("NL"));
    let empty = format!("{}\n\nE", unique("NL"));
    std::env::set_var(&empty, "");
    let cases = [
        key("\nA=\n\nB"),
        br#"{"x\n\ny":"v"}"#.to_vec(),
        key(&unset),
        key(&empty),
    ];
    for settings in cases {
        let fail = refusal(resolve(&settings));
        assert!(!fail.text().contains('\n'), "{:?}", fail.text());
    }
    std::env::remove_var(&empty);
    // The instance-settings refusal (`open`/`check`) names the setting too.
    let fail = refusal(settle(br#"{"x\n\ny":1}"#));
    assert_eq!(fail.code(), refused::R_CONFIG);
    assert!(!fail.text().contains('\n'), "{:?}", fail.text());
    assert!(
        fail.text().contains(r"settings.x\n\ny "),
        "{:?}",
        fail.text()
    );
}

/// A mis-encoded value refused under a name carrying line breaks: the refusal stays one line.
#[cfg(unix)]
#[test]
fn a_mis_encoded_value_under_a_multi_line_name_is_refused_on_one_line() {
    use std::os::unix::ffi::OsStrExt;
    let var = format!("{}\n\nU", unique("NL"));
    std::env::set_var(&var, std::ffi::OsStr::from_bytes(b"ab\xffcd"));
    let fail = refusal(resolve(&key(&var)));
    std::env::remove_var(&var);
    assert_eq!(fail.code(), refused::R_INVALID);
    assert!(!fail.text().contains('\n'), "{:?}", fail.text());
}

/// Settings that are not one JSON object (bytes after the object included) are refused as a malformed
/// reference.
#[test]
fn malformed_reference_settings_are_invalid() {
    for settings in [
        &b"[1]"[..],
        b"null",
        b"\"key\"",
        br#"{"key":"A""#,
        br#"{"key":"A",}"#,
        br#"{"key":"A"} x"#,
        br#"{"key":"A"}{"key":"B"}"#,
        // A member that is not valid JSON, wherever it sits and whatever follows it.
        br#"{"key":"A","x":[tru]}"#,
        br#"{"key":"A","x":01}"#,
        br#"{"key":"A","x":{"y":}}"#,
        br#"{"key":"A\q"}"#,
        br#"{"key":[1,],"key":"A"}"#,
        br#"{"key":"A","x":"\ud800"}"#,
        b"{\"key\":\"A\",\"x\":\"\xff\"}",
        b"{\"key\":\"A\nB\"}",
        b"{\"key\":\"A\xff\"}",
    ] {
        let fail = refusal(resolve(settings));
        assert_eq!(fail.code(), refused::R_INVALID, "{settings:?}");
        assert_eq!(
            fail.text(),
            "secret module 'env': a reference's settings must be one JSON object (fail-closed)",
            "{settings:?}"
        );
    }
}

/// With several unknown settings the refusal names the first in byte order, wherever each was written.
#[test]
fn several_other_settings_name_the_first_in_byte_order() {
    for settings in [
        &br#"{"zeta":1,"alpha":2}"#[..],
        br#"{"alpha":2,"zeta":1}"#,
        br#"{"zeta":"X","key":"Y","alpha":[1]}"#,
    ] {
        assert_eq!(
            refusal(resolve(settings)).text(),
            "secret module 'env' does not take settings.alpha; a reference names only \
             settings.key (fail-closed)",
            "{settings:?}"
        );
    }
}

/// A `key` written twice is read as its last occurrence.
#[test]
fn a_repeated_key_is_read_as_its_last_occurrence() {
    let var = unique("TWICE");
    std::env::set_var(&var, "v");
    let last_names_it = format!(r#"{{"key":"NO=PE","key":"{var}"}}"#);
    assert_eq!(
        &resolve(last_names_it.as_bytes()).expect("resolves")[..],
        b"v"
    );
    let last_is_not_text = format!(r#"{{"key":"{var}","key":5}}"#);
    assert_eq!(
        refusal(resolve(last_is_not_text.as_bytes())).text(),
        MISSING_KEY
    );
    std::env::remove_var(&var);
}

/// None or an empty object opens the source; a setting is refused naming it (the first in byte order when
/// there are several), as are bytes that are not one JSON object.
#[test]
fn instance_settings_are_none_and_a_setting_is_refused_naming_it() {
    let text = |bytes: &[u8]| refusal(settle(bytes)).text().to_owned();
    for ok in [&b""[..], b"{}", b" { } ", b"\n"] {
        assert!(settle(ok).is_ok(), "{ok:?}");
    }
    assert_eq!(
        text(br#"{"key":"X"}"#),
        "secret module 'env' takes no settings; remove settings.key (each reference names \
         its variable in its own settings.key)"
    );
    for two in [&br#"{"b":1,"a":2}"#[..], br#"{"a":2,"b":1}"#] {
        assert_eq!(
            text(two),
            "secret module 'env' takes no settings; remove settings.a (each reference names \
             its variable in its own settings.key)"
        );
    }
    for bad in [&b"[1]"[..], b"null", b"\"x\"", b"7", b"{", b"{} x"] {
        assert_eq!(text(bad), "settings: must be a JSON object", "{bad:?}");
        assert_eq!(refusal(settle(bad)).code(), refused::R_CONFIG);
    }
}

/// The engine proves a caller never receives this source's refusals by scanning its answers for the needles
/// `build.rs` publishes, ASCII case-insensitively. So every refusal of `resolve` holds a needle, and every
/// needle is held by a refusal: one that matches nothing proves nothing.
#[test]
fn the_published_scan_needles_cover_every_refusal_of_resolve() {
    let needles: Vec<String> =
        serde_json::from_str(include_str!("../../tests/source_scan_needles.json"))
            .expect("a JSON list of strings");
    let text = |settings: &[u8]| refusal(resolve(settings)).text().to_ascii_lowercase();
    let mut texts = vec![
        text(b"[1]"),
        text(br#"{"kye":"X"}"#),
        text(b"{}"),
        text(&key("A=B")),
        text(&key(&unique("SCAN_UNSET"))),
    ];
    let empty = unique("SCAN_EMPTY");
    std::env::set_var(&empty, "");
    texts.push(text(&key(&empty)));
    std::env::remove_var(&empty);
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let var = unique("SCAN_NOTUTF8");
        std::env::set_var(&var, std::ffi::OsStr::from_bytes(b"ab\xffcd"));
        texts.push(text(&key(&var)));
        std::env::remove_var(&var);
    }
    let holds = |text: &str, needle: &str| text.contains(&needle.to_ascii_lowercase());
    for text in &texts {
        assert!(
            needles.iter().any(|needle| holds(text, needle)),
            "no needle matches the refusal: {text}"
        );
    }
    for needle in &needles {
        assert!(
            texts.iter().any(|text| holds(text, needle)),
            "the needle matches no refusal: {needle}"
        );
    }
}

/// Only the image compiled into busbar states D_RESOLVES_OFFLINE (core refuses it from a dropped-in image).
/// CI tests `--all-features`, which turns `dropped-in` on, so the declaration itself is pinned as well.
#[test]
fn only_the_linked_image_resolves_offline() {
    assert_eq!(
        std::hint::black_box(<Env as Secret>::OFFLINE),
        !cfg!(feature = "dropped-in")
    );
    assert!(
        include_str!("../lib.rs")
            .contains(r#"const OFFLINE: bool = !cfg!(feature = "dropped-in");"#),
        "OFFLINE must be stated exactly when the image is not dropped in"
    );
}
