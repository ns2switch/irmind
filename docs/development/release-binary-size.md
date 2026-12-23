# Release binary size

Set `CARGO_PROFILE_RELEASE_STRIP=symbols` explicitly in the release workflow for both workspaces. Keep packaging flags out of the root manifest because native mapping identities commit its bytes. Existing published assets stay unchanged.

## Runtime and diagnostic checks

The controlled copies preserve every allocated section's address, length,
read/write/execute/TLS flags and SHA-256 payload. This includes `.text`, read-only
constants, dynamic linkage, `.eh_frame` and `.gcc_except_table`. GNU objcopy also
changes a non-runtime `SHF_INFO_LINK` section-header flag; the comparison reports
runtime flags separately rather than pretending the entire file is identical.

The CLI's version and root/ingest/verify-export help outputs are byte-identical
when both copies use the same executable basename. The stripped helper passes
the native containment probe and decodes all 14 records of the synthetic EVTX
fixture, with all 9,533 protocol bytes identical before and after stripping.
A missing-export error and its exit code are identical as well. These tests supplement the unchanged current-format golden and custody
contracts.

Panic behavior remains `unwind`. Ordinary errors and their cause strings remain
available. Offline symbolized native panic backtraces need an unstripped developer
build, for example with `CARGO_PROFILE_RELEASE_STRIP=none`; this setting is not a
reason to replace normal operational error diagnostics with panics.

## Crate and feature review

The `nm` analysis groups defined text
symbols by their first Rust namespace or native prefix and counts same-address
aliases once. Inlining, shared generics and overlapping symbols make these
estimates approximate. They are not the bytes saved by removing a crate.

The largest groups include core/alloc monomorphizations, Parquet, Arrow arrays and
selection, aws-lc native routines, the application, SQLite and object storage.
Arrow and Parquet use one major version (59); rustls also has one version. Several
libraries span incompatible API generations: base64 0.22/0.23, digest 0.10/0.11,
rand 0.8/0.10, getrandom 0.2/0.3/0.4 and syn 2/3. Some are build-time macros;
lockfile duplication alone is not binary duplication.

Both ring and aws-lc are required by the reviewed authentication/TLS dependency
paths. Unifying providers would require a separate supported-algorithm and TLS
review. Default modules, provider credentials and TLS features are retained.

| Release setting | Current value | Action |
| --- | --- | --- |
| `opt-level` | 3 | Keep throughput-oriented code generation. |
| `lto` | false | Keep; cross-crate thin LTO needs measured size, link-time and query comparisons. |
| `codegen-units` | 16 | Keep; reducing it may increase compile time and changes generated code. |
| `strip` | symbols via environment | Make release packaging explicit for both workspaces. |
| `panic` | unwind | Keep cleanup, rollback and error behavior. |

Changing optimization level, removing unwind behavior or dropping product
features is outside this size fix. See Cargo's [profile reference](https://doc.rust-lang.org/cargo/reference/profiles.html).

## Reproduce the controlled comparison

Download the two tagged Linux assets and their `SHA256SUMS`, verify the checksums,
and verify release signatures as described in [platforms](../platforms.md).
Keep the originals unchanged. Use a copy named `release-before`, then run:

```sh
objcopy -s release-before release-after
python3 scripts/analyze_elf_size.py release-before release-after
```

For a local stripped build, set `CARGO_PROFILE_RELEASE_STRIP=symbols` when
running `cargo build --release -p irmind --locked`; the helper uses the same
environment setting in its separate workspace.

The development script needs Python 3 and GNU binutils (`readelf`, `nm`,
`objcopy` for the copy step). It never executes an input binary and adds no
production dependency. The raw measurements
include artifact SHA-256 values, section measurements and namespace totals.
