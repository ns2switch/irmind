# Local WebAssembly hooks

[Español](es/hooks.md)

A hook receives one bounded request and returns one response. Its module runs
in an isolated process on Linux x86-64 or arm64, with a Wasmi interpreter and
the two imports listed below. The package uses the case's existing policy
and approval flow. A hook can veto a tool only if the analyst admitted it in
required-before mode. An after hook observes the settled outcome. A status
hook supplies plain text for one status segment.

## Compile the templates

Build the examples from the repository root with its pinned Rust toolchain.
Both templates use the WebAssembly baseline without WASI and have no crate
dependencies.

```sh
rustup target add wasm32v1-none
rustc --edition 2024 --target wasm32v1-none --crate-type cdylib \
  -C opt-level=s -C panic=abort -C link-arg=--strip-all \
  examples/hooks/tool.rs -o tool-hook.wasm
rustc --edition 2024 --target wasm32v1-none --crate-type cdylib \
  -C opt-level=s -C panic=abort -C link-arg=--strip-all \
  examples/hooks/status.rs -o status-hook.wasm
sha256sum tool-hook.wasm status-hook.wasm
```

The first template returns pass. The second returns the advisory text
`Local hook ready` for the status bar. Review the compiled module's hash
before signing its admission. Rebuild and review the new hash after every
change to a module.

## Admit and retire a hook

Open the case on Linux and run `/hooks profile` to see the runtime, policy
and configuration hashes. Install a copy of the exact Wasm module as
`hooks/programs/<module SHA-256>` under the IRMind data directory. Use a
regular file. IRMind checks the hash again against the sealed bytes it
passes to the worker.

Save the manifest as JSON. This example uses mode 0, a required hook before
`graph_summary`. Substitute the four displayed hashes and a unique UUID.

```json
{
  "version": 1,
  "id": "00000000-0000-4000-8000-000000000081",
  "program": "MODULE_SHA256",
  "runtime": "RUNTIME_SHA256",
  "configuration": "MODE_0_CONFIGURATION_SHA256",
  "mode": 0,
  "tools": ["graph_summary"],
  "policy": "POLICY_SHA256",
  "max_input_bytes": 16384,
  "max_output_bytes": 4096,
  "timeout_ms": 1000
}
```

With `/hooks admit <manifest.json>`, read the preview and sign the exact
admission. Mode 1 gives advice before a call and mode 2 observes its settled
outcome. For the status template, use mode 3, its configuration hash and
an empty `tools` array. The status projection contains only tool-call
and model-token counts. The organization can reduce the default ceiling of
256 evaluations per case using `max_status_hook_evaluations_per_case` in
`policy.toml`. A value of `0` disables status-hook evaluation.
Retirement is an Analyst-signed operation from
`/hooks retire <admission SHA-256>`. Retrieve that hash with `/hooks list`.

## Receipts and concurrent cases

Each engine runtime has four shared hook slots. If concurrent cases share an
engine, for example through a server, and all four slots are in use, a new hook
does not wait for a slot. IRMind records outcome `4` (unavailable). A required
before-hook always fails closed in this situation and blocks the tool. A current
`irmind serve` stdio session admits one case per process, so independent stdio
processes have separate pools.

If an after-hook may have run and its signed receipt cannot be recorded, IRMind
withholds its output and shows a session warning in the conversation and `/hooks`.
The warning is local and unsigned. The signed case still describes the tool's
settled result, and a later successful invocation receives its own receipt.

## Guest interface

Export linear memory as `memory` and an entry function `irmind_run () -> ()`.
Import at most the following functions from the module `irmind`.

| Function | Behaviour |
|---|---|
| `read_input(address: i32, capacity: i32) -> i32` | Returns the input length. Copies the complete request if capacity is sufficient and positive. |
| `write_output(address: i32, length: i32)` | Copies the single, bounded response. Invalid ranges and duplicate responses trap. |

The request contains its invocation UUID, phase, admitted tool identifier,
action digest and the fields allowed by the host. The template copies the
UUID into its response. Treat the response as plain text. The application
validates and guards it before using it. See the [hook contract](development/v08-hook-contract.md)
for the signed records and application limits.

An import such as `irmind.open_file`, `irmind.socket`, or any WASI import
fails validation. The native worker independently checks that the process
cannot read unrelated files or open connections before it validates the
module. Fuel, guest memory, tables and the outer wall-clock limit apply to
every invocation.

The repository's distribution check uses synthetic modules to exercise both
forbidden imports against the installed Linux worker. From the repository
root, run it against a build that includes hooks.

```sh
python3 -B .github/scripts/smoke_release_hook_worker.py "$(command -v irmind)"
```
