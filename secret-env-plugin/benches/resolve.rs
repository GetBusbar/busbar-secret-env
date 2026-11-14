// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The request path through the linked door, measured raw (no dispatcher): `resolve` of a set
//! variable into the host's buffer, and `check` of a reference. Reports ns/op percentiles and
//! allocations/bytes per call from a counting global allocator. Run with
//! `cargo bench -p busbar-secret-env-plugin --bench resolve`.

use std::alloc::{GlobalAlloc, Layout, System};
use std::ffi::c_void;
use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Instant;

use busbar_contract::abi::mechanism::call::{Blob, Op, Outcome, BLOB_JSON};
use busbar_contract::abi::mechanism::lifecycle::{OpenIn, OpenOut};
use busbar_contract::abi::secret::{self, CheckIn, Ops, ResolveIn, ResolveOut};
use busbar_plugin_loader::dispatch::{in_head, out_head, NO_BLOB};

static ALLOCS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);

struct Counting;

// SAFETY: every request is forwarded to `System` unchanged; the counters are plain atomics.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        BYTES.fetch_add(layout.size() as u64, Relaxed);
        // SAFETY: forwarded unchanged.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: forwarded unchanged.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        BYTES.fetch_add(new as u64, Relaxed);
        // SAFETY: forwarded unchanged.
        unsafe { System.realloc(ptr, layout, new) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

const VAR: &str = "BUSBAR_SECRET_ENV_BENCH_SET";
const VALUE: &str = "s3cr3t-env-bench-value-0123456789abcdef";

fn json(bytes: &[u8]) -> Blob {
    Blob {
        ptr: bytes.as_ptr(),
        len: bytes.len(),
        fmt: BLOB_JSON,
        flags: 0,
    }
}

fn ops() -> &'static Ops {
    // SAFETY: the secret kind's door answers a whole `secret::Ops`, alive for the program.
    unsafe { &*busbar_secret_env_plugin::door().ops().cast::<Ops>() }
}

fn open(ops: &Ops) -> *mut c_void {
    let open: Op = ops.head.open.expect("open is wired");
    let mut head = in_head();
    head.size = size_of::<OpenIn>() as u32;
    head.op = busbar_contract::abi::mechanism::lifecycle::slot::OPEN;
    let mut oh = out_head();
    oh.size = size_of::<OpenOut>() as u32;
    let input = OpenIn {
        head,
        host: std::ptr::null(),
        settings: NO_BLOB,
        secrets: std::ptr::null(),
        secrets_len: 0,
        generation: 1,
        err_buf: std::ptr::null_mut(),
        err_cap: 0,
    };
    let mut out = OpenOut {
        head: oh,
        instance: std::ptr::null_mut(),
        err_len: 0,
    };
    // SAFETY: `input`/`out` are the slot's whole in/out, live for the call.
    let r = unsafe {
        open(
            std::ptr::null_mut(),
            std::ptr::from_ref(&input).cast(),
            std::ptr::from_mut(&mut out).cast(),
        )
    };
    assert_eq!(r.outcome(), Outcome::Ready);
    out.instance
}

fn resolve(op: Op, instance: *mut c_void, settings: &[u8], buf: &mut [u8]) -> Outcome {
    let mut head = in_head();
    head.size = size_of::<ResolveIn>() as u32;
    head.op = secret::slot::RESOLVE;
    let input = ResolveIn {
        head,
        settings: json(settings),
        secret_buf: buf.as_mut_ptr(),
        secret_cap: buf.len(),
    };
    let mut oh = out_head();
    oh.size = size_of::<ResolveOut>() as u32;
    let mut out = ResolveOut {
        head: oh,
        secret: NO_BLOB,
        error_kind: 0,
        _reserved: 0,
        needed: 0,
    };
    // SAFETY: `input`/`out` are the slot's whole in/out; `settings` and `buf` outlive the call.
    unsafe {
        op(
            instance,
            std::ptr::from_ref(&input).cast(),
            std::ptr::from_mut(&mut out).cast(),
        )
    }
    .outcome()
}

fn check(op: Op, settings: &[u8], err: &mut [u8]) -> Outcome {
    let mut head = in_head();
    head.size = size_of::<CheckIn>() as u32;
    head.op = secret::slot::CHECK;
    let input = CheckIn {
        head,
        settings: json(settings),
        err_buf: err.as_mut_ptr(),
        err_cap: err.len(),
    };
    let mut out = out_head();
    // SAFETY: `input`/`out` are the slot's whole in/out; `settings` and `err` outlive the call.
    unsafe {
        op(
            std::ptr::null_mut(),
            std::ptr::from_ref(&input).cast(),
            std::ptr::from_mut(&mut out).cast(),
        )
    }
    .outcome()
}

fn measure(name: &str, expect: Outcome, mut f: impl FnMut() -> Outcome) {
    const WARM: usize = 20_000;
    const BATCH: usize = 64;
    const SAMPLES: usize = 20_000;
    for _ in 0..WARM {
        assert_eq!(black_box(f()), expect, "{name}");
    }
    let mut ns = Vec::with_capacity(SAMPLES);
    let (a1, b1) = (ALLOCS.load(Relaxed), BYTES.load(Relaxed));
    for _ in 0..SAMPLES {
        let t = Instant::now();
        for _ in 0..BATCH {
            black_box(f());
        }
        ns.push(t.elapsed().as_nanos() as f64 / BATCH as f64);
    }
    let calls = (SAMPLES * BATCH) as f64;
    let allocs = (ALLOCS.load(Relaxed) - a1) as f64 / calls;
    let bytes = (BYTES.load(Relaxed) - b1) as f64 / calls;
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
    let ops = ops();
    let instance = open(ops);
    let resolve_op = ops.resolve.expect("resolve is wired");
    let check_op = ops.check.expect("check is wired");
    let sugar = format!(r#"{{"key":"{VAR}"}}"#).into_bytes();
    let spaced = format!(r#"{{ "key" : "{VAR}" }}"#).into_bytes();
    let unset = br#"{"key":"BUSBAR_SECRET_ENV_BENCH_UNSET"}"#.to_vec();
    let mut buf = vec![0_u8; 256];
    let mut err = vec![0_u8; 512];

    measure("resolve set (sugar)", Outcome::Ready, || {
        resolve(resolve_op, instance, &sugar, &mut buf)
    });
    measure("resolve set (spaced)", Outcome::Ready, || {
        resolve(resolve_op, instance, &spaced, &mut buf)
    });
    measure("resolve unset (NOT_FOUND)", Outcome::Failed, || {
        resolve(resolve_op, instance, &unset, &mut buf)
    });
    measure("check ok", Outcome::Ready, || {
        check(check_op, &sugar, &mut err)
    });
}
