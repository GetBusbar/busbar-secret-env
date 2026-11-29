// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies plugin source files never reference SDK ABI/wire types outside tests.

use std::path::Path;

use proc_macro2::{Spacing, TokenStream, TokenTree};

const ROOT: &str = "busbar_plugin_sdk";

const MODULES: &[&str] = &[
    "records", "ffi", "types", "call", "wire", "__wire", "bridge", "tag", "kinds",
];
const ITEMS: &[&str] = &[
    "Call",
    "RawOut",
    "Status",
    "HostFns",
    "Host",
    "ChainBytes",
    "Reply",
];

/// `in_use` is true while the stream is part of a `use` item, where a module is named without a
/// following `::` when it is aliased or is the last segment. `at_root` is true when the stream is the
/// group of a `busbar_plugin_sdk::{..}` import, so each of its members is a path from the SDK root.
fn scan_tokens(
    stream: TokenStream,
    path: &Path,
    mut in_use: bool,
    at_root: bool,
    found: &mut Vec<String>,
) {
    let tokens: Vec<_> = stream.into_iter().collect();
    let mut tokens = tokens.iter();
    let mut after_as = false;
    // Whether the next token directly follows `busbar_plugin_sdk::`.
    let mut root_next = at_root;
    while let Some(token) = tokens.next() {
        let from_root = std::mem::replace(&mut root_next, false);
        let ident = match token {
            TokenTree::Group(group) => {
                scan_tokens(group.stream(), path, in_use, from_root, found);
                continue;
            }
            TokenTree::Punct(p) if p.as_char() == ',' => {
                root_next = at_root;
                continue;
            }
            // A glob import of the SDK root brings its wire modules in unnamed.
            TokenTree::Punct(p) if p.as_char() == '*' && from_root => {
                let line = p.span().start().line;
                found.push(format!("{}:{line}: names `{ROOT}::*`", path.display()));
                continue;
            }
            TokenTree::Punct(p) if p.as_char() == ';' => {
                in_use = false;
                continue;
            }
            // A lifetime or label is an apostrophe followed by an identifier.
            TokenTree::Punct(p) if p.as_char() == '\'' => {
                tokens.next();
                continue;
            }
            TokenTree::Ident(ident) => ident,
            _ => continue,
        };
        let name = ident.to_string();
        if name == "use" {
            // `use<..>` is precise capturing in a bound, not an import.
            in_use = !matches!(
                tokens.as_slice().first(),
                Some(TokenTree::Punct(p)) if p.as_char() == '<'
            );
            continue;
        }
        // The name after `as` in an import is a local alias, not an SDK module.
        let is_alias = after_as;
        after_as = in_use && name == "as";
        let word = name.strip_prefix("r#").unwrap_or(&name);
        let path_next = matches!(
            tokens.as_slice(),
            [TokenTree::Punct(a), TokenTree::Punct(b), ..]
                if a.as_char() == ':' && a.spacing() == Spacing::Joint && b.as_char() == ':'
        );
        let line = ident.span().start().line;
        // An alias of the SDK root would hide every path that starts at it.
        if (word == ROOT || (from_root && word == "self"))
            && matches!(tokens.as_slice().first(), Some(TokenTree::Ident(next)) if next == "as")
        {
            found.push(format!("{}:{line}: names `{ROOT} as`", path.display()));
            continue;
        }
        if word == ROOT && path_next {
            tokens.next();
            tokens.next();
            root_next = true;
            continue;
        }
        let need_need = word == "need"
            && matches!(
                tokens.as_slice().get(2),
                Some(TokenTree::Ident(next)) if next == "need" || next == "r#need"
            );
        let module = MODULES.contains(&word) && (path_next || (in_use && !is_alias));
        // `secret` at the SDK root is this kind's raw wire module; `typed::secret` is the typed interface.
        let raw_kind = from_root && word == "secret";
        if ITEMS.contains(&word) || module || raw_kind || (path_next && need_need) {
            found.push(format!("{}:{line}: names `{word}`", path.display()));
        }
    }
}

fn scan(dir: &Path, found: &mut Vec<String>) {
    for entry in std::fs::read_dir(dir).expect("src is readable") {
        let path = entry.expect("an entry").path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_owned();
        if path.is_dir() {
            if name != "tests" {
                scan(&path, found);
            }
            continue;
        }
        if !name.ends_with(".rs") || name.ends_with("tests.rs") {
            continue;
        }
        let src = std::fs::read_to_string(&path).expect("a source file");
        let stream = src
            .parse()
            .unwrap_or_else(|err| panic!("cannot tokenize {}: {err}", path.display()));
        scan_tokens(stream, &path, false, false, found);
    }
}

fn findings(src: &str) -> Vec<String> {
    let mut found = Vec::new();
    scan_tokens(
        src.parse().expect("valid fixture"),
        Path::new("fixture.rs"),
        false,
        false,
        &mut found,
    );
    found
}

#[test]
fn comments_and_literals_are_ignored() {
    let src = r##"/* Host /* ffi::Call */ Status */
        // RawOut
        let _ = ("Reply", r"Host", br#"wire::Call"#, '"');
        let _ = r#"a "quote" and HostFns"#;
        fn f<'Host>() {}"##;
    assert!(findings(src).is_empty());
}

#[test]
fn raw_identifiers_and_following_names_are_scanned() {
    let src = "fn f() { let r#type = r#ffi /* comment */ ::r#Call; Host; need::need(); }";
    assert_eq!(
        findings(src),
        [
            "fixture.rs:1: names `ffi`",
            "fixture.rs:1: names `Call`",
            "fixture.rs:1: names `Host`",
            "fixture.rs:1: names `need`",
        ]
    );
}

#[test]
fn aliased_and_grouped_module_imports_are_scanned() {
    assert_eq!(
        findings("use busbar_plugin_sdk::records as r; fn f(_: r::Writer) {}"),
        ["fixture.rs:1: names `records`"]
    );
    assert_eq!(
        findings("use busbar_plugin_sdk::{ffi as f, typed::Plugin}; fn g(_: f::LinkedPlugin) {}"),
        ["fixture.rs:1: names `ffi`"]
    );
}

/// The secret kind's own raw wire module is refused at the SDK root (`secret`) and by its full path
/// (`kinds::secret`), however it is imported; the typed interface's `typed::secret` is not.
#[test]
fn the_secret_kinds_wire_module_is_scanned() {
    for (src, word) in [
        (
            "use busbar_plugin_sdk::secret::{SugarRec, SUGAR_ALIAS};",
            "secret",
        ),
        (
            "const F: u32 = busbar_plugin_sdk::kinds::secret::F_LEASE_S;",
            "kinds",
        ),
        (
            "fn f() { busbar_plugin_sdk::r#secret::resolves_offline(d); }",
            "secret",
        ),
        (
            "use busbar_plugin_sdk::{fail::Fail, secret as s};",
            "secret",
        ),
        ("use {busbar_plugin_sdk::{{secret::tag}}};", "secret"),
        ("use busbar_plugin_sdk::*;", "busbar_plugin_sdk::*"),
        ("use busbar_plugin_sdk as sdk;", "busbar_plugin_sdk as"),
        (
            "use busbar_plugin_sdk::{self as sdk};",
            "busbar_plugin_sdk as",
        ),
    ] {
        let want = format!("fixture.rs:1: names `{word}`");
        assert!(findings(src).contains(&want), "{src}: {:?}", findings(src));
    }
    for src in [
        "use busbar_plugin_sdk::typed::secret::{Role, Secret, Sugar, Value};",
        "use busbar_plugin_sdk::{fail::Fail, typed::{self, secret}};",
        "use busbar_plugin_sdk::typed::{secret, Plugin};",
        "use busbar_plugin_sdk::fail::*;",
        "busbar_plugin_sdk::export!(secret::PLUGIN);",
        "fn f(secret: u8) -> u8 { secret * 2 }",
    ] {
        assert!(findings(src).is_empty(), "{src}: {:?}", findings(src));
    }
}

#[test]
fn module_names_outside_import_paths_are_ignored() {
    for src in [
        "fn f(tag: u8) -> u32 { tag as u32 }",
        "use std::fmt as wire; fn f(tag: u8) -> u8 { tag }",
        "fn f<T>(tag: T) -> impl Sized + use<T> { tag }",
    ] {
        assert!(findings(src).is_empty(), "{src}");
    }
}

#[test]
fn line_numbers_include_escaped_newlines() {
    let src = r#"let _ = "first\
        second\
        third";
        let _: Reply;"#;
    assert_eq!(findings(src), ["fixture.rs:4: names `Reply`"]);
}

#[test]
fn the_source_names_no_abi_type() {
    let mut found = Vec::new();
    for krate in [
        env!("CARGO_MANIFEST_DIR"),
        concat!(env!("CARGO_MANIFEST_DIR"), "-plugin"),
    ] {
        scan(&Path::new(krate).join("src"), &mut found);
    }
    assert!(
        found.is_empty(),
        "the typed interface hides the wire:\n{}",
        found.join("\n")
    );
}
