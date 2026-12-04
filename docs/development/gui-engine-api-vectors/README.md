# Proposed graphical engine API vectors

These fixtures belong to the [RPC V3 proposal](../gui-engine-api-contract.md)
and its [Spanish version](../../es/development/gui-engine-api-contract.md).
They use synthetic identities, paths, digests and case state. The fixtures
encode transport bytes and expected effects. Authenticated case evidence
and existing signed records must be exercised separately in implementation tests.

`launch_arguments` contains the proposed argument arrays after the verified
executable path. `requests_hex` and `replies_hex` contain complete frames with a four-byte
big-endian length. The handshake cases also contain raw magic bytes. Rejected
length prefixes can occur without a body. `setup` describes trusted fixture
state supplied out of band to the harness. `native_event` describes a trusted
local input injected by the harness. It is never a message from the GUI.
`expected` states the expected admission, denial, read or custody effect.
`view_j_sha256` records the separately domain-bound review digest where present.

Regenerate and compare from the repository root with Python 3.

```sh
python3 -B docs/development/gui-engine-api-vectors/generate.py
python3 -B docs/development/gui-engine-api-vectors/generate.py --check
```

The samples cover all nine stages, including invalid wire data, pre-admission
failure, a catalog requesting case authority, a replaced input or export
destination, repeated and expired reviews, partial Sigma results, stale reports,
unknown cache cost and the difference between exactly 25% and above 25% for a
subagent plan. They define no new signed case record.
