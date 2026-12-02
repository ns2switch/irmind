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
ban, license and source checks for the workspace and fuzz lockfiles.

## Linked size and reproducibility

The baseline is [v0.8.0-beta.1](https://github.com/ns2switch/irmind/releases/tag/v0.8.0-beta.1)
(`cb50e813`). The hook build measures [`a16206ae`](https://github.com/ns2switch/irmind/actions/runs/46984449856),
which includes the hook isolation and receipt-warning code. Subsequent
commits update the documentation and authoring templates and pin the
complete audit-kind list in a test. Sizes are raw executable bytes. The
deltas cover the whole change from beta.1, including shared code on
unsupported platforms.
The production dependency graph includes Wasmi only on Linux x86-64 and arm64.

The distribution jobs use Rust and Cargo 1.97.1, `cargo build --release --locked`,
stripped symbols, incremental compilation off and the combined
native mapping manifest V2. The main executable uses ThinLTO and one
codegen unit on Linux and Windows, mold 2.42.1 on Linux x86-64,
`/Brepro` on Windows, and fixed, remapped workspace, Cargo and output
paths on macOS with its default release optimization. The helper is
compiled from its separately locked workspace in a fixed staged tree.
Each comparison builds both executables twice and checks their SHA-256
digests. Each artifact carries its own `BUILD-ENVIRONMENT.json` and
`SHA256SUMS`. [Distribution build procedure](../reproducible-builds.md)

| Target | Main before | Main with hooks | Main Δ | EVTX helper before → after | Two-build SHA-256 |
|---|---:|---:|---:|---:|---|
| Linux x86-64 | 50,544,840 | 52,269,512 | +1,724,672 | 1,290,064 → 1,290,128 | [Both match](https://github.com/ns2switch/irmind/actions/runs/46984449856/job/143849234937) |
| Linux arm64 | 42,831,856 | 44,339,440 | +1,507,584 | 1,250,152 → 1,250,152 | [Both match](https://github.com/ns2switch/irmind/actions/runs/46984449856/job/143849234903) |
| macOS Intel | 50,982,104 | 51,462,392 | +480,288 | 1,179,220 → 1,179,228 | [Both match](https://github.com/ns2switch/irmind/actions/runs/46984449856/job/143849234962) |
| macOS Apple Silicon | 46,402,928 | 46,732,240 | +329,312 | 1,158,448 → 1,158,448 | [Both match](https://github.com/ns2switch/irmind/actions/runs/46984449856/job/143849235002) |
| Windows x86-64 | 52,158,464 | 52,605,952 | +447,488 | 1,124,864 → 1,124,864 | [Both match](https://github.com/ns2switch/irmind/actions/runs/46984449856/job/143849234908) |

The runner image revisions changed on Linux x86-64 and Windows x86-64.
The recorded compiler, Cargo, linker and SDK versions matched.

## AddressSanitizer

The local bounded runs completed 708,161 inputs for the framed worker
and 550,273 for guarded responses, each in 31 seconds, without sanitizer
findings. Both targets run within the existing scheduled fuzz workflow.
