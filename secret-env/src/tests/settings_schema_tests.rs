// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The two schemas the plugin declares (D_SCHEMA for the instance, D_REF_SCHEMA for a reference), judged with
//! the same cases as the logic. C-SECRET-REF (IF section 14): the 1.5.x `check` accept/refuse corpus gives the
//! same verdict through the declared schema.

fn validator(text: &str) -> jsonschema::Validator {
    let schema: serde_json::Value = serde_json::from_str(text).expect("schema JSON");
    jsonschema::validator_for(&schema).expect("valid schema")
}

#[test]
fn the_instance_schema_accepts_only_an_empty_object() {
    let validator = validator(crate::SETTINGS_SCHEMA);
    for (text, accepted) in [
        (r#"{}"#, true),
        (r#"null"#, false),
        (r#"[]"#, false),
        (r#""""#, false),
        (r#"{"var":"EXAMPLE"}"#, false),
    ] {
        assert_eq!(
            validator
                .is_valid(&serde_json::from_str::<serde_json::Value>(text).expect("case JSON")),
            accepted,
            "schema: {text}"
        );
    }
}

/// C-SECRET-REF: every case is a reference `settings` object and the 1.5.x `check` verdict for it.
#[test]
fn the_reference_schema_gives_the_1_5_x_check_verdict() {
    let validator = validator(crate::REF_SCHEMA);
    for (text, accepted) in [
        (r#"{"key":"MY_VAR"}"#, true),
        (r#"{"key":" padded "}"#, true),
        (r#"{"key":"päss"}"#, true),
        (r#"{"key":"A B"}"#, true),
        (r#"{}"#, false),
        (r#"{"key":""}"#, false),
        (r#"{"key":"  "}"#, false),
        (r#"{"key":"\t\n"}"#, false),
        (r#"{"key":"\u00a0"}"#, false),
        (r#"{"key":"\u0085"}"#, false),
        (r#"{"key":"\u1680\u2007\u2028\u202f\u205f\u3000"}"#, false),
        (r#"{"key":"\u0085A\u3000"}"#, true),
        (r#"{"key":"\ufeff"}"#, true),
        (r#"{"key":"A=B"}"#, false),
        (r#"{"key":"=x"}"#, false),
        (r#"{"key":"A\u0000B"}"#, false),
        (r#"{"key":5}"#, false),
        (r#"{"key":null}"#, false),
        (r#"{"key":["A"]}"#, false),
        (r#"{"key":"A","path":"/x"}"#, false),
        (r#"{"path":"/x"}"#, false),
        (r#"[]"#, false),
        (r#""key""#, false),
    ] {
        assert_eq!(
            validator
                .is_valid(&serde_json::from_str::<serde_json::Value>(text).expect("case JSON")),
            accepted,
            "reference schema: {text}"
        );
    }
}
