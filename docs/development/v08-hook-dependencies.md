# Linux hook dependency review

The interpreter uses Wasmi 2.0.4 with default features disabled. The enabled
features are `validate`, `stable`, `deterministic` and `portable-dispatch`.
The portable dispatch loop also keeps the host stack bounded in a debug build.
The guest has two bounded I/O imports. The native worker enters Landlock and
seccomp before consuming module bytes.

The root lock adds six packages. The full eight-package interpreter closure
also uses the existing `bitflags` and `libm`. The interpreter does not link
into macOS or Windows, and the EVTX helper remains a separate workspace.
The production features do not pull in the optional hash collections, WAT
parser, WASI, runtime compiler or a JIT.

| Package | Version | Declared MSRV | License |
|---|---|---|---|
| wasmi | 2.0.4 | 1.86 | MIT OR Apache-2.0 |
| wasmi_collections | 2.0.4 | 1.86 | MIT OR Apache-2.0 |
| wasmi_core | 2.0.4 | 1.86 | MIT OR Apache-2.0 |
| wasmi_ir | 2.0.4 | 1.86 | MIT OR Apache-2.0 |
| wasmparser | 0.228.0 | 1.76 | MIT OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception |
| spin | 0.9.9 | 1.38 | MIT |
| bitflags (already present) | 2.13.2 | 1.56 | MIT OR Apache-2.0 |
| libm (already present) | 0.2.16 | 1.63 | MIT |

The values are from the crate manifests for the versions resolved in
`Cargo.lock`. The local `cargo deny --locked check` passed the advisory,
ban, license and source checks. The release rehearsal will compare linked
size and reproducibility on the five distribution targets using the exact
release configuration.
