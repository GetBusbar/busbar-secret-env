<!-- fleet:header:begin (rendered by `busbar-release plugin heal` from example-private/busbar-release template/ and busbar's plugins.yaml; edit it there) -->
# busbar-secret-env

First-party signed kind:secret plugin cdylib: the environment-variable secret source (`{ env: VAR }`), packaged as a droppable busbar plugin. busbar links it in the default build; a build without it resolves `{ env: VAR }` only when the signed tarball is dropped into plugins/.

| kind | alias | crate | busbar | license |
|---|---|---|---|---|
| `secret` | `env` | `busbar-secret-env-plugin` | 1.6.0 (pinned in `.busbar-ref`) | Apache-2.0 |

<!-- fleet:header:end -->

## What it is for

`busbar-secret-env` is a `kind: secret` busbar plugin on the MIN-3 plugin interface. It resolves a secret
reference `{ env: VAR }` to the bytes of the environment variable `VAR`, exactly as stored (untrimmed).

It is linked in busbar's default build and also ships as a droppable cdylib for builds without it.
It reads only the process environment: no files, no network.

## Config

The plugin declares its own shorthand: `{ env: MY_VAR }` is the sugar for
`{ module: env, settings: { key: MY_VAR } }` (the word `env` is also accepted as a `module:` value). It resolves
to the environment variable named by `key`, byte for byte (untrimmed).

A reference names `key` and nothing else. The plugin declares the schema of one reference (D_REF_SCHEMA), and
busbar validates every reference against it at `--validate`, boot and apply, before anything resolves: a missing
or blank `key`, one containing `=` or NUL, or any other setting is refused there. `resolve` repeats the same
judgment and fails INVALID. An unset variable fails NOT_FOUND ("is unset"); a non-UTF-8 or empty one fails
INVALID; a whitespace-only value is returned as read. The value is copied into a wiped buffer, and a refused
value is wiped as it drops. No refusal carries the secret.

The source takes no instance settings: none or `{}` opens it, and any setting is refused naming it. 1.5.x
settings were already that shape, so `open` converts nothing and answers no CONFIG.

## Build

The dropped-in image is the release cdylib of `busbar-secret-env-plugin` with `--features dropped-in`, built in
its own CI step. `dropped-in` puts the `busbar_plugin` symbol in the cdylib; a build that links the logic crate
as a row carries no symbol. Only the linked row states D_RESOLVES_OFFLINE (core resolves its references at
`--validate`); `dropped-in` also reaches the logic crate and leaves it out, since core refuses a dropped-in image
that states it.

## Tests

Unit tests judge the logic and both declared schemas (including the 1.5.x reference corpus). The plugin's
integration test checks the `dropped-in` feature wiring. Plugin conformance (admission, describe, open, resolve, migrate)
is data in `testing/conformance/cases.toml`, run in CI by `busbar-plugin-conformance` (busbar-release's runner, crate `busbar-release-plugin-conformance`) over the built image.

## License

Apache-2.0. See [LICENSE](LICENSE).
