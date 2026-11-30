# Local MCP tools

[Español](es/mcp.md)

IRMind v0.8 can run explicitly admitted read-only stdio servers in local cases.
MCP starts disabled. The distributed Linux builds support x86_64 and arm64
with Linux 5.15 or newer, Landlock ABI 1 and seccomp. The runtime will refuse
to start if its native checks fail. macOS and Windows can verify exported
cases with MCP receipts. Running servers on those platforms is future work.

## Capture the interpreter profile

Use a distribution-managed CPython 3.11 or 3.12 at `/usr/bin/python3.11`
or `/usr/bin/python3.12`, with its system C library, standard library
and `_ctypes` extension. This profile supports Debian-style glibc package
paths and a closed list of library names. It uses the operating system's
Python installation and the policy bridge embedded in the verified IRMind
binary. Virtual environments, third-party packages and server-provided
native extensions are outside this profile.

For CPython 3.12 on Ubuntu 24.04, capture the profile as follows.

```sh
irmind mcp profile --minor 12 \
  --library libc.so.6 --library libm.so.6 --library libz.so.1 \
  --library libexpat.so.1 --library libffi.so.8 --library libgcc_s.so.1 > runtime.json
```

The profile lists the libraries whose exact opened bytes IRMind will stage.
If a distribution build also links `libpython`, include its versioned name
as another `--library`. A missing or different library prevents launch.
Review the profile and place it under `mcp/profiles/<sha256>` inside the
IRMind data directory. Use the SHA-256 of the exact file bytes as its name.
Place the reviewed Python server under `mcp/programs/<sha256>` in the same
data directory. The server is at most 1 MiB. Submit its bytes as a single
file. IRMind supplies `json`, `os` and `sys` through the qualified Python
runtime. The server must use LF-delimited UTF-8 JSON-RPC over stdio and
MCP revision `2025-11-25`.

## Admit and call a server

Review an admission JSON file against the
[MCP contract](development/v08-mcp-contract.md). Its `program`, `runtime`
and `policy` fields hold the lowercase SHA-256 of the server, captured
profile and organization policy file. Each tool commits to its name,
description and closed input schema. Use the SHA-256 of the canonical
descriptor described in the contract. For the first projection, the
separator between the domain and the field list below is a single NUL byte.

```text
irmind-mcp-case-row-reference-v1\0source:sha256,row:u64,result:text
```

Use risk code 0 for each tool. Sort tools by name and include a fresh UUID.
At the local terminal, compare the displayed hashes with the reviewed files
and type the digest that IRMind requests. IRMind enumerates the exact
descriptors behind the native boundary before appending the Analyst receipt.

```sh
irmind --policy policy.toml --enable-local-mcp mcp admit reviewed.json
irmind --policy policy.toml --enable-local-mcp mcp call CASE_ID ADMISSION_SHA256 TOOL SOURCE_SHA256 0
```

The source and row must resolve inside the local case. The server receives
the authorized source digest and row index. It can return bounded text,
which ContentGuard screens before presentation or model use. Case and
organization policy still decide whether the call can proceed. To enable
the tool in the TUI for the current session, launch it with the same
policy and opt-in flag. The tool does not discover other servers.

Changing the program, captured runtime or policy requires a fresh
admission. Use `irmind mcp retire ADMISSION_SHA256 REASON` to retire a
specific admission from the local terminal. Verification and V12 export
retain the proof for calls made while it was active. An offline recipient
can authenticate those proofs without running any server.
