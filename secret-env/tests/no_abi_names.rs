// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies plugin source files never reference SDK ABI/wire types outside tests.

use std::path::Path;

use proc_macro2::{Spacing, TokenStream, TokenTree};

const MODULES: &[&str] = &[
    "records", "ffi", "types", "call", "wire", "__wire", "bridge", "tag",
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

fn scan_tokens(stream: TokenStream, path: &Path, found: &mut Vec<String>) {
    let tokens: Vec<_> = stream.into_iter().collect();
    let mut tokens = tokens.iter();
    while let Some(token) = tokens.next() {
        let ident = match token {
            TokenTree::Group(group) => {
                scan_tokens(group.stream(), path, found);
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
        let word = name.strip_prefix("r#").unwrap_or(&name);
        let path_next = matches!(
            tokens.as_slice(),
            [TokenTree::Punct(a), TokenTree::Punct(b), ..]
                if a.as_char() == ':' && a.spacing() == Spacing::Joint && b.as_char() == ':'
        );
        let need_need = word == "need"
            && matches!(
                tokens.as_slice().get(2),
                Some(TokenTree::Ident(next)) if next == "need" || next == "r#need"
            );
        if ITEMS.contains(&word) || (path_next && (MODULES.contains(&word) || need_need)) {
            let line = ident.span().start().line;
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
        scan_tokens(stream, &path, found);
    }
}

fn findings(src: &str) -> Vec<String> {
    let mut found = Vec::new();
    scan_tokens(
        src.parse().expect("valid fixture"),
        Path::new("fixture.rs"),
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
