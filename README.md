<!-- fleet:header:begin (rendered by `busbar-release plugin heal` from example-private/busbar-release template/ and busbar's plugins.yaml; edit it there) -->
# busbar-secret-env

First-party signed kind:secret plugin cdylib: the environment-variable secret source (`{ env: VAR }`), packaged as a droppable busbar plugin. busbar links it in the default build; a build without it resolves `{ env: VAR }` only when the signed tarball is dropped into plugins/.

| kind | alias | crate | busbar | license |
|---|---|---|---|---|
| `secret` | `env` | `busbar-secret-env-plugin` | 1.6.0 (pinned in `.busbar-ref`) | Apache-2.0 |

<!-- fleet:header:end -->

## What it is for

`busbar-secret-env` is a `kind: secret` busbar plugin. It resolves a secret reference `{ env: VAR }`
to the bytes of the environment variable `VAR`, exactly as stored (untrimmed).

It is linked in busbar's default build and also ships as a droppable cdylib for builds without it.
It reads only the process environment: no files, no network.

## Config

Configured under the `env` module name. A secret reference is `{ env: MY_VAR }`, the sugar for
`{ module: env, settings: { key: ... } }`; it resolves to the environment variable named by `key`, byte for byte (untrimmed).

A reference names `key` and nothing else: a missing or blank `key`, or one containing `=` or NUL (not a valid variable name), fails INVALID, and so does
any other setting, named in the refusal. An unset variable fails NOT_FOUND ("is unset"); a non-UTF-8 or empty one fails INVALID; a whitespace-only value is returned as read; Busbar refuses it at admission. The value is read into a wiped buffer, and a refused value is wiped as it drops. No refusal carries the secret.

The source takes no instance settings (`secrets.env.settings`): none or `{}` opens it, and any
setting is refused naming it, at `validate`, `open` and `refresh` alike.

Reference `check` validates the key and allowed settings without reading the environment. A
well-formed reference to an unset variable passes this syntax check; `resolve` judges its value.

## Build

```bash
cargo build --release -p busbar-secret-env-plugin --features dropped-in
```

`dropped-in` puts the `busbar_plugin_door` symbol in the cdylib; a build that links the logic
crate as a row carries no door symbol.

## Tests

```bash
cargo build --release --locked -p busbar-secret-env-plugin --lib --features dropped-in
BUSBAR_PLUGIN_CDYLIB="$PWD/target/release/libbusbar_secret_env_plugin.so" cargo test --release --workspace --locked
```

The conformance tests load the freshly built dropped-in cdylib named by the absolute path in
`BUSBAR_PLUGIN_CDYLIB` (`.dylib` on macOS); without it they fail.

## License

Apache-2.0. See [LICENSE](LICENSE).
