# busbar-secret-env

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Busbar](https://img.shields.io/badge/busbar-1.6.0-0A66C2)](https://getbusbar.com)
[![Plugin kind](https://img.shields.io/badge/kind-secret-2ea043)](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md)

The environment-variable secret source for Busbar: a `kind: secret` plugin (canonical name `busbar-secret-env`,
config alias `env`) that resolves the reference `{ env: VAR }` to the value of the environment variable `VAR`,
byte for byte. It is **linked into the default Busbar 1.6.0 distribution** and is also packageable as a
droppable signed plugin tarball for core-only builds.

| kind | alias | canonical name | crates | busbar | license |
|---|---|---|---|---|---|
| `secret` | `env` | `busbar-secret-env` | `busbar-secret-env` (logic, rlib), `busbar-secret-env-plugin` (cdylib) | 1.6.0 | Apache-2.0 |

It reads only the process environment: no files, no network.

## Installation & enabling (Busbar 1.6.0)

**Default build.** The plugin is linked into the default `busbar` 1.6.0 binary. Nothing needs to be installed
or enabled: `{ env: VAR }` references work out of the box, and no `plugins.enabled: true` is required.

**Core-only / minimal builds.** A build that does not link the plugin resolves `{ env: VAR }` only when the
signed plugin tarball is dropped into `plugins.dir` and the module is admitted under `secrets:`:

```yaml
plugins:
  enabled: true
  dir: plugins

secrets:
  env:
    module: env
```

Busbar verifies first-party signed tarballs automatically at load through its release chain: the ECDSA P-256
plugin root keys compiled into the binary verify the tarball's keys document, which names the release signer
that signed the release manifest listing the plugin's SHA-256. `busbar --list-plugins` lists the tarballs in
`plugins.dir` with their signature and status; it unpacks each tarball and checks the library bytes against the
manifest and the release chain, but loads no plugin code, so the linked `env` source does not appear in it.
Check a config with `busbar --validate`. See
[docs/verify.md](https://github.com/GetBusbar/busbar/blob/main/docs/verify.md#a-plugin).

## Configuration (1.6.0 YAML)

Use a reference anywhere Busbar's config takes a secret. The plugin declares its own shorthand: `{ env: VAR }` is
sugar for `{ module: env, settings: { key: VAR } }`:

```yaml
auth:
  signing_key: { env: BUSBAR_SIGNING_KEY }
  signing_keys_verify_only:
    - { env: BUSBAR_SIGNING_KEY_PREVIOUS }
```

Note: `auth.signing_keys_verify_only` currently requires the `{ env: VAR }` shorthand form rather than
`{ module: env, settings: { key: ... } }`.

The source takes **no instance settings**. In the linked build it resolves offline and needs no top-level
`secrets:` entry; in a dropped-in build, declare `secrets: { env: { module: env } }` to admit the module.
Whenever a `secrets:` entry is given, its `settings` must be omitted or `{}`.

### Reference settings

| Key | Type | Required | Default | Constraint |
|---|---|---|---|---|
| `key` | string | yes | — | The environment variable name. Must not be blank (whitespace-only, Unicode whitespace included) and must not contain `=` or NUL. No other key is accepted. |

### Instance settings

None. Omit `settings` or give an empty object `{}`. Any setting is refused `R_CONFIG`, naming the first offending
key in byte order (`secret module 'env' takes no settings; remove settings.<name> ...`). Settings that are not
one JSON object are refused `R_CONFIG` (`settings: must be a JSON object`).

## Behavior

**Validation.** The plugin declares the schema of one reference (`D_REF_SCHEMA`,
[`secret-env/src/ref.schema.json`](secret-env/src/ref.schema.json)) and its instance schema (`D_SCHEMA`,
[`secret-env/src/settings.schema.json`](secret-env/src/settings.schema.json)). Busbar reads both but, at the
engine this repository pins, does not check settings against either:

- **Instance settings** are judged by the plugin's own `open`/`check`, which `--validate` also runs for a
  `secrets:` entry.
- **References** are judged by `resolve`, before any environment lookup. It returns `R_INVALID` for a missing or
  non-string `key`, an empty key, a key made up entirely of Unicode whitespace (including U+0085), a key
  containing `=` or NUL, or any extra setting.

For shorthand provider references such as `api_key: { env: VAR }`, `busbar --validate` resolves the variable
and refuses the config if it is unset (so CI jobs running `--validate` must supply those variables or expect
a refusal). For long-form references (`{ module: env, settings: { ... } }`), `busbar --validate` checks only
that the reference's module is available: a malformed reference (for example `settings: { kye: OPENAI_KEY }`)
passes `--validate` and is refused when it is resolved, so do not rely on `--validate` alone to catch one.

**Resolve results.**

| Condition | Result |
|---|---|
| Variable set, non-empty, valid UTF-8 | The value exactly as stored, untrimmed |
| Value is whitespace-only | Returned as read (only an empty value is refused) |
| Variable unset | `R_NOT_FOUND` (`... environment variable 'VAR' is unset`) |
| Value is empty | `R_INVALID` (`... resolved to an EMPTY value; a secret must be non-empty (fail-closed)`) |
| Value is not valid UTF-8 | `R_INVALID` (`... is not valid UTF-8`) |
| Missing, blank, non-string, or `=`/NUL-containing `key`; extra setting; not one JSON object | `R_INVALID` |

A padded `key` is looked up as written (untrimmed), so `" FOO"` does not find `FOO`.

**Offline resolution.** The linked image states `D_RESOLVES_OFFLINE`, so core may resolve its references at
`--validate`. The dropped-in image does not state it, because core refuses it from any image not compiled into
its binary.

**Division of responsibility.** Caching, TTL, wiping the host's copy, audit and reference-cycle checks belong to
Busbar core, not to this plugin.

## Security

- **Fail-closed.** Every malformed reference, unset variable, empty value or non-UTF-8 value is refused; nothing
  falls back to a default.
- **No secret in refusals.** No refusal carries the value. Variable names are shown escaped, and a `key`
  containing `=` or NUL is shown only up to that character. This matters because looking up `A=B` could
  otherwise return part of variable `A`'s value.
- **Zeroized buffers.** The value is moved straight from the OS allocation into a buffer that wipes itself when
  dropped. A value refused after it was read (empty or non-UTF-8) is wiped too.
- **No egress.** The plugin reads only the process environment and opens no files or network connections.
- **No unsafe code.** Both crates are `#![forbid(unsafe_code)]`. The only exemption is the SDK `export!` macro
  that emits the `busbar_plugin` symbol in the dropped-in image.
- **Signed distribution.** Dropped-in tarballs are verified at load through Busbar's release chain: plugin root
  keys (ECDSA P-256) compiled into the binary, then the keys document, then the signed release manifest. See
  [docs/verify.md](https://github.com/GetBusbar/busbar/blob/main/docs/verify.md#a-plugin).

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Build

The workspace has two crates. `busbar-secret-env` is the logic rlib that a Busbar build links; it exports no
symbol. `busbar-secret-env-plugin` is the cdylib that packages it. The dropped-in image is the release cdylib of
`busbar-secret-env-plugin` built with `--features dropped-in`. That feature emits the one exported symbol,
`busbar_plugin`, and forwards `busbar-secret-env/dropped-in` to the logic crate so the image leaves out
`D_RESOLVES_OFFLINE`.

## Conformance & tests

- **Unit tests** (`secret-env/src/tests/`) cover resolution (byte-for-byte, untrimmed, empty vs whitespace-only
  values, unset, non-UTF-8, `=`/NUL names, Unicode-blank keys, no value leaking into refusals) and check both
  declared schemas against a fixed accept/refuse corpus.
- **Integration tests** (`secret-env-plugin/tests/`) check that the `dropped-in` feature reaches the logic crate.
  With that feature on, the wire golden test drives the linked `PLUGIN` header through its real entries (it does
  not load the cdylib) and compares the answers byte for byte with a recorded transcript
  ([`wire_golden.txt`](secret-env-plugin/tests/wire_golden.txt)): describe, check and open, then eight reference
  fixtures through `resolve` (a value, unset, empty, blank, `=`, an extra setting, a non-object, a missing `key`),
  then a second describe, check and open with a non-empty instance setting, where check and open are refused. The non-UTF-8 refusal is not in the transcript; the unit tests
  cover it. The `open` answer's instance pointer is zeroed before comparison because it is a per-run address.
- **Plugin conformance** (admission, describe, open, resolve, migrate) is data in
  [`testing/conformance/cases.toml`](testing/conformance/cases.toml), run against the built image. It asserts
  that the image declares `D_SUGAR` and `D_REF_SCHEMA` and that the dropped-in image omits `D_RESOLVES_OFFLINE`.

## Contributing & license

See [CONTRIBUTING.md](CONTRIBUTING.md). Licensed under Apache-2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE).
