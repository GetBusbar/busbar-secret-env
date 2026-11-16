// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Observe the source's owned value, not the process environment or arbitrary heap storage.
//! An unregistered copy is out of scope: finding one would read memory the probe cannot prove is
//! initialized.
//!
//! The probe is the SDK boundary's `Watch` row (SDK-SAFE-TEST-HOST §3.4): this binary's one global
//! allocator, which reads the one block a test names as that block is freed. The source names its
//! owned value through [`watch`], and only on a thread that runs a wipe scope ([`observed`]), so a
//! resolve on another test's thread never names a block.

use std::cell::Cell;

use busbar_contract::abi::sdk::cred::Held;
use busbar_plugin_test::{Block, Freed, Watch};

#[global_allocator]
static ALLOCATOR: Watch = Watch::new();

const VALUE: &[u8] = b"CANARY-ENV-VALUE-5d1e";

std::thread_local! {
    /// This thread runs a wipe scope: the value the source registers is its watched block.
    static WATCHING: Cell<bool> = const { Cell::new(false) };
}

pub(super) fn watch(bytes: &[u8]) {
    if !bytes.is_empty() && WATCHING.with(Cell::get) {
        ALLOCATOR.block(bytes.as_ptr(), bytes.len());
    }
}

/// Runs `f` armed, with the value the source registers on this thread as the watched block.
fn observed(f: impl FnOnce()) -> Freed {
    struct Off;
    impl Drop for Off {
        fn drop(&mut self) {
            WATCHING.with(|w| w.set(false));
        }
    }
    ALLOCATOR.armed(b"", || {
        let _off = Off;
        WATCHING.with(|w| w.set(true));
        f();
    })
}

/// The watched `label` block was freed, and wiped first.
fn assert_wiped(freed: &Freed, label: &str) {
    assert!(
        freed.block.is_some(),
        "no initialized payload was registered for {label}, or its destruction was not observed: \
         {freed:?}"
    );
    assert_eq!(
        freed.block,
        Some(Block {
            nonzero: false,
            canary: false
        }),
        "the initialized payload must be wiped before deallocation: {freed:?}"
    );
}

#[test]
fn a_resolved_value_is_wiped_before_it_is_freed() {
    let var = format!("BUSBAR_SECRET_ENV_WIPING_RESOLVED_{}", std::process::id());
    std::env::set_var(&var, std::str::from_utf8(VALUE).unwrap());
    let settings = serde_json::json!({ "key": var })
        .as_object()
        .unwrap()
        .clone();

    let report = observed(|| {
        let resolved = super::resolve(&settings).expect("the variable resolves");
        assert!(
            resolved == Held::new(VALUE.to_vec()),
            "the actual value resolves"
        );
        drop(resolved);
    });

    std::env::remove_var(&var);
    assert_wiped(&report, "environment value");
}

#[cfg(unix)]
#[test]
fn a_refused_non_utf8_value_is_wiped_before_it_is_freed() {
    use busbar_contract::secret::SecretErrorKind;
    use std::os::unix::ffi::OsStrExt;

    let var = format!("BUSBAR_SECRET_ENV_WIPING_NOT_UTF8_{}", std::process::id());
    let mut value = VALUE.to_vec();
    value.push(0xff);
    std::env::set_var(&var, std::ffi::OsStr::from_bytes(&value));
    let settings = serde_json::json!({ "key": var })
        .as_object()
        .unwrap()
        .clone();

    let report = observed(|| {
        let refused = super::resolve(&settings)
            .err()
            .expect("non-UTF-8 is refused");
        assert_eq!(refused.kind, SecretErrorKind::Invalid);
        assert!(!refused
            .message
            .contains(std::str::from_utf8(VALUE).unwrap()));
        drop(refused);
    });

    std::env::remove_var(&var);
    assert_wiped(&report, "environment value");
}

/// What one resolve through the actual door answered.
struct DoorAnswer {
    outcome: busbar_contract::abi::mechanism::call::Outcome,
    lease: u64,
    /// The answered blob's address and length.
    secret_at: usize,
    secret_len: usize,
    needed: u64,
    /// The lent host buffer's address and what it holds after the crossing.
    buffer_at: usize,
    buffer: Vec<u8>,
}

/// One resolve of `settings` through the crate's own door, opened by the safe test host, into a
/// host buffer of `cap` bytes: the outcome, the `needed` it states, and the buffer afterwards.
fn resolve_through_the_actual_door(
    settings: &[u8],
    cap: usize,
) -> (
    busbar_contract::abi::mechanism::call::Outcome,
    usize,
    Vec<u8>,
) {
    use busbar_contract::abi::mechanism::call::{Outcome, BLOB_JSON};
    use busbar_contract::abi::secret::{self, ResolveIn};
    use busbar_plugin_test::{Called, Host, Image, Loans, Secret};

    let host = Host::new(busbar_contract::services::test_caller_binding());
    // OPEN with absent settings, then READY: refused unless the door answers READY.
    let mut opened = host
        .open(Image::<Secret>::linked(crate::door::door), "env", b"")
        .unwrap_or_else(|e| panic!("the actual door opens: {e:?}"));

    let mut input = Loans::<ResolveIn>::new();
    input.settings(settings, BLOB_JSON);
    let lent = input.secret_buf(cap);
    let mut answered = None;
    let report = observed(|| {
        answered = Some(match opened.call::<{ secret::slot::RESOLVE }>(input) {
            Called::Ready(a) => DoorAnswer {
                outcome: a.outcome(),
                lease: a.get(|o| o.head.lease),
                secret_at: a.get(|o| o.secret.ptr.addr()),
                secret_len: a.get(|o| o.secret.len),
                needed: a.get(|o| o.needed),
                buffer_at: a.read(&lent).as_ptr().addr(),
                buffer: a.read(&lent).to_vec(),
            },
            Called::Pending(p) => {
                p.leak_loans();
                panic!("an env resolve never answers SHORT");
            }
        });
    });
    // CLOSE, through the dispatcher.
    drop(opened);

    let output = answered.expect("the resolve answered");
    assert_wiped(&report, "environment value");
    assert_eq!(output.lease, 0);
    if output.outcome == Outcome::Ready {
        assert_eq!(output.secret_at, output.buffer_at);
        assert_eq!(output.secret_len, VALUE.len());
    } else {
        assert_eq!(output.secret_at, 0, "no blob is answered");
        assert_eq!(output.secret_len, 0);
    }
    (output.outcome, output.needed as usize, output.buffer)
}

#[test]
fn the_actual_door_wipes_the_resolved_value_on_success_and_short_buffer() {
    use busbar_contract::abi::mechanism::call::Outcome;

    let var = format!("BUSBAR_SECRET_ENV_WIPING_DOOR_{}", std::process::id());
    std::env::set_var(&var, std::str::from_utf8(VALUE).unwrap());
    let settings = serde_json::to_vec(&serde_json::json!({"key": var})).unwrap();
    let (full_outcome, full_needed, mut full) =
        resolve_through_the_actual_door(&settings, VALUE.len());
    let full_answer = (full_outcome, full_needed);
    let (short_outcome, short_needed, short) =
        resolve_through_the_actual_door(&settings, VALUE.len() - 1);
    let short_answer = (short_outcome, short_needed);
    std::env::remove_var(&var);

    assert_eq!(full_answer, (Outcome::Ready, 0));
    assert_eq!(full.as_slice(), VALUE);
    assert_eq!(short_answer, (Outcome::Failed, VALUE.len()));
    assert!(short.iter().all(|byte| *byte == 0));
    full.fill(0);
}

// The probe's own controls, now over the `Watch` row: it sees an unwiped payload, it sees a wiped
// one, and naming a block is not a receipt that it was freed.

#[test]
fn an_unwiped_payload_is_detected_without_reading_its_spare_capacity() {
    let report = ALLOCATOR.armed(b"", || {
        let mut payload = Vec::with_capacity(16_384);
        payload.resize(8193, 0);
        payload[8192] = b'!';
        ALLOCATOR.block(payload.as_ptr(), payload.len());

        drop(Vec::<u8>::with_capacity(8192));
        drop(payload);
    });
    assert!(
        report.block.is_some(),
        "the negative control was actually freed"
    );
    assert_eq!(
        report.block,
        Some(Block {
            nonzero: true,
            canary: false
        })
    );
}

#[test]
fn a_held_payload_is_wiped_before_its_matched_deallocation() {
    let report = ALLOCATOR.armed(b"", || {
        let mut payload = Vec::with_capacity(16_384);
        payload.resize(8193, b'!');
        ALLOCATOR.block(payload.as_ptr(), payload.len());
        drop(busbar_contract::abi::sdk::cred::Held::new(payload));
    });
    assert_wiped(&report, "held control");
}

#[test]
fn a_live_payload_has_no_deallocation_receipt() {
    let payload = b"still owned".to_vec();
    let report = ALLOCATOR.armed(b"", || {
        ALLOCATOR.block(payload.as_ptr(), payload.len());
    });
    assert!(
        report.block.is_none(),
        "registration is not a destruction receipt"
    );
    drop(payload);
}
