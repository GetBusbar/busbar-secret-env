// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The request path through the linked door, opened by the safe test host and crossed through the
//! loader's real (ticket-less) crossing: `resolve` of a set variable into the host's buffer, and
//! `check` of a reference. Reports ns/op percentiles, then allocations/bytes per call from the SDK
//! boundary's `Watch` allocator (armed only for the counting pass, so the timed pass runs on the
//! plain system allocator). Each call lends its own `in` (settings and buffer owned by its loans),
//! as the host lends one per crossing. Run with
//! `cargo bench -p busbar-secret-env-plugin --bench resolve`.

use std::hint::black_box;
use std::time::Instant;

use busbar_contract::abi::mechanism::call::{Outcome, BLOB_JSON};
use busbar_contract::abi::secret::{self, CheckIn, ResolveIn};
use busbar_plugin_test::{Called, Host, Image, Loans, Opened, Secret, Watch};

#[global_allocator]
static GLOBAL: Watch = Watch::new();

const VAR: &str = "BUSBAR_SECRET_ENV_BENCH_SET";
const VALUE: &str = "s3cr3t-env-bench-value-0123456789abcdef";

/// The authoritative outcome of one crossing.
fn outcome<In, Out>(called: Called<'_, In, Out>) -> Outcome {
    match called {
        Called::Ready(a) => a.outcome(),
        Called::Pending(p) => {
            p.leak_loans();
            panic!("an env resolve or check never answers SHORT");
        }
    }
}

fn resolve(t: &mut Opened<Secret>, settings: &[u8], cap: usize) -> Outcome {
    let mut input = Loans::<ResolveIn>::new();
    input.settings(settings, BLOB_JSON);
    let _buffer = input.secret_buf(cap);
    outcome(t.call::<{ secret::slot::RESOLVE }>(input))
}

fn check(t: &mut Opened<Secret>, settings: &[u8]) -> Outcome {
    let mut input = Loans::<CheckIn>::new();
    input.settings(settings, BLOB_JSON);
    outcome(t.call::<{ secret::slot::CHECK }>(input))
}

fn measure(name: &str, expect: Outcome, mut f: impl FnMut() -> Outcome) {
    const WARM: usize = 20_000;
    const BATCH: usize = 64;
    const SAMPLES: usize = 20_000;
    for _ in 0..WARM {
        assert_eq!(black_box(f()), expect, "{name}");
    }
    let mut ns = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let t = Instant::now();
        for _ in 0..BATCH {
            black_box(f());
        }
        ns.push(t.elapsed().as_nanos() as f64 / BATCH as f64);
    }
    let calls = SAMPLES * BATCH;
    let counted = GLOBAL.armed(b"", || {
        for _ in 0..calls {
            black_box(f());
        }
    });
    let allocs = counted.allocs as f64 / calls as f64;
    let bytes = counted.alloc_bytes as f64 / calls as f64;
    ns.sort_by(f64::total_cmp);
    let pct = |p: f64| ns[((ns.len() as f64 * p) as usize).min(ns.len() - 1)];
    println!(
        "{name:<34} p50 {:>7.1} ns  p99 {:>7.1} ns  p999 {:>7.1} ns  allocs/call {allocs:.2}  bytes/call {bytes:.1}",
        pct(0.50),
        pct(0.99),
        pct(0.999),
    );
}

fn main() {
    // Edition 2021: set before any door reads the environment, single-threaded.
    std::env::set_var(VAR, VALUE);
    let host = Host::new(busbar_contract::services::test_caller_binding());
    let mut t = host
        .open(
            Image::<Secret>::linked(busbar_secret_env_plugin::door),
            "env",
            b"",
        )
        .unwrap_or_else(|e| panic!("the env door opens: {e:?}"));
    let sugar = format!(r#"{{"key":"{VAR}"}}"#).into_bytes();
    let spaced = format!(r#"{{ "key" : "{VAR}" }}"#).into_bytes();
    let unset = br#"{"key":"BUSBAR_SECRET_ENV_BENCH_UNSET"}"#.to_vec();

    measure("resolve set (sugar)", Outcome::Ready, || {
        resolve(&mut t, &sugar, 256)
    });
    measure("resolve set (spaced)", Outcome::Ready, || {
        resolve(&mut t, &spaced, 256)
    });
    measure("resolve unset (NOT_FOUND)", Outcome::Failed, || {
        resolve(&mut t, &unset, 256)
    });
    measure("check ok", Outcome::Ready, || check(&mut t, &sugar));
}
