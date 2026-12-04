# Proposed graphical engine API vectors

These fixtures belong to the [RPC V3 proposal](../gui-engine-api-contract.md)
and its [Spanish version](../../es/development/gui-engine-api-contract.md).
They use synthetic identities, paths, digests and case state. The fixtures
encode transport bytes and expected effects. Authenticated case evidence
and existing signed records must be exercised separately in implementation tests.

`launch_arguments` contains the proposed argument arrays after the verified
executable path. `requests_hex` and `replies_hex` contain complete frames with a
four-byte big-endian length. Admission samples also contain the raw magic bytes.
On the file-keystore route the first request item is the secret frame before
magic and hello. The synthetic phrase is a fixture sentinel, never a real
credential. The terminal route has no secret frame. Rejected length prefixes
can occur without a body.

`setup` describes trusted fixture state supplied out of band to the harness.
`timeline` contains ordered harness events that happen after the named request
and its reply and before the next request. Event 0 is before the first
request. For startup cases, `after_request: 1` refers to the first wire item.
Elsewhere it is an RPC request ID. The events never come from the GUI.
`advance_clocks` sets absolute wall time and elapsed monotonic time since
`setup.now`. A verifier completion runs the real contract checks against
the fixture state. `expected` states the admission, denial, read or custody
effect. `view_j_sha256` records the separately domain-bound review digest
where present. The tool approval sample keeps the V2 digest and code domains.

Regenerate and compare from the repository root with Python 3.

```sh
python3 -B docs/development/gui-engine-api-vectors/generate.py
python3 -B docs/development/gui-engine-api-vectors/generate.py --check
```

The samples cover all nine stages, including invalid wire data, file and
terminal admission, the OS-keystore handoff, the two review deadlines, and
replay of a closed presentation. A successful review can complete after the
60-second preparation deadline. Append cases exercise all six listing methods,
including a newly installed Sigma package whose digest sorts before the
cursor. Separate cases cover a changed seal, a changed paginated status and
a mismatched filter. The remaining cases include replaced input or export
destinations, partial Sigma results, stale reports, unknown cache cost and
the difference between exactly 25% and above 25% for a subagent plan. They
define no new signed case record.
