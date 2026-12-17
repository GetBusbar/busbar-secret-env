# Contributing to busbar-secret-env

Thanks for your interest in improving `busbar-secret-env`.

## Ground rules

- Be respectful and constructive in all project spaces (see
  [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)).
- By contributing, you agree your contributions are licensed under the project's
  [Apache-2.0](LICENSE) license.
- Security issues go through [SECURITY.md](SECURITY.md), **not** public issues.

## Layout

Every busbar plugin repo has the same skeleton. This one is a two-crate Cargo workspace: `secret-env/` holds the plugin's logic and `secret-env-plugin/` is the thin `cdylib` that packages it as a droppable `kind: secret` plugin. busbar itself is a git dependency
named by the tag in `.busbar-ref` (`engine-green`); the commit it resolved to is pinned only in
`Cargo.lock`, which CI builds `--locked`. The CI, release, dependency and lint configuration
are rendered by `busbar-release plugin heal` from the fleet template (example-private/busbar-release
`template/`), [busbar's plugin registry](https://github.com/GetBusbar/busbar/blob/main/plugins.yaml)
and busbar's dependency policy (`fleet/deps.toml` and the root `[workspace.dependencies]`
at the pin); change them there, not here.

## This repo tests itself against busbar

Internal CI tests against the commit `Cargo.lock` pins. It runs formatting, strict Clippy,
dependency checks and this repository's ordinary Rust tests: the unit tests in `secret-env/src/tests/`
and the in-process wire golden (`secret-env-plugin/tests/wire_golden.rs`), which drives the linked
`PLUGIN` header through its real entries. No test loads the cdylib. The built dropped-in image is
exercised by the plugin conformance CI job over [`testing/conformance/cases.toml`](testing/conformance/cases.toml).

Keep product assertions in this repository. Exercise both images (linked and dropped-in) and retain negative
cases that distinguish a refused input or failed operation from success. There is no shared kind
script or generated host adapter. Configure any real service backends and existing test-only
features in this repository's registry entry; test-image features do not change production builds.

The plugin keeps its own `Cargo.lock`. Heal seeds its resolution from busbar's lock at the pin;
this does not make the two complete dependency graphs or every resolved version identical.

## Before you open a pull request

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --release --locked -p busbar-secret-env-plugin --lib --features dropped-in
cargo test --release --workspace --all-features --locked
cargo test --release --locked -p busbar-secret-env   # the linked image (no dropped-in)
```

The README's Tests section names any live backend the full suite needs. Add or update
tests for any behavior change, and update the README when you change behavior or
config. Keep commits focused and describe what changed, why, and how it was verified.
