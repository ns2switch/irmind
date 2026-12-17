# Proposed structured EVTX query

[Español](../es/development/evtx-query-contract.md)

Status. Contract for review. Proposed release is v0.8.4 so v0.8.3 can ship
its approved fixes independently. The query requires no new signed
format, dependency, mapping or ingestion index. If the projection cannot
read a field without changing those contracts, stop for a separate review.

## Tool and policy

`evtx_query` is a read-only local case tool. It reads only verified
indexed original event fields for sources whose signed parser is
`parser-evtx`. It cannot open paths, change case scope or execute XPath,
regular expressions, XML or instructions from a value. The ordinary
local evidence permission, tool-call budget, cancellation and case
and organisation scope apply. An initial version exposes it to the
analyst and the main model. Subagent use needs verified task-view
integration before it can be advertised to a child.

Use scalar arguments supported by the current tool-call protocol.

| Argument | Contract |
|---|---|
| `from`, `to` | Required paired UTC RFC 3339 timestamps. Half-open `[from,to)`, at most seven days. |
| `channel`, `provider` | Optional exact strings, each 1–256 UTF-8 bytes. The event provider means its authenticated System Provider Name. |
| `event_id` | Optional unsigned decimal ID from 0 to 65535. Match a JSON integer or canonical decimal string as found in the evtx projection. Read scalar or `#text` only. |
| `system_field`, `system_op`, `system_value` | Optional complete triple, `eq` or `contains`. Closed fields `Computer`, `EventRecordID`, `Level`, `Task`, `Opcode`, `Keywords`, `UserID`. Typed numeric fields compare decimal integers, without exponent or sign, and accept `eq` only. Other fields match scalar text. |
| `data_field`, `data_op`, `data_value` | Optional complete triple. Match one exact EventData field name. Name length 1–128 bytes, value 1–512 bytes. `eq` or literal, case-sensitive `contains`. |
| `order`, `limit` | `asc` or `desc`, default `asc`. Row limit 1–50, default 20. |

At least one of channel, provider or Event ID is required. All supplied
predicates are ANDed. Missing, null, differently typed or ambiguous values do
not match. Duplicate EventData names, arrays of scalars with ambiguous
provenance and unrecognised shapes are counted as unavailable fields for the
predicate. Never stringify an object or convert type mismatches into hits.
Validate all names and values before executing. Reject controls, arbitrary
paths, unknown arguments and incomplete triples. Retain the existing
parsed EventData `#text` and name conventions, with no recursive lookup.
`TaskContent` is an opaque string. The query can return this field without
executing or expanding its XML.

The model description says to use this tool when a channel, provider,
ID, known Windows event field or precise time interval can narrow a
question. Use text search for exploration when those discriminators
are unavailable. An absence claim requires complete coverage.

## Bounds and results

Prune by authenticated source, time and case filters, then inspect fields from
the existing verified indexed bytes. Proposed ceilings per request are 100,000
inspected rows, 128 MiB of decoded rows, 2 seconds and 16 MiB working memory.
Check cancellation between row groups and rows. If verified timestamp order
is not already available, keep a bounded heap of candidate matches. Sort by
`(timestamp, source_sha256, record_index)` in the requested direction.
A partially scanned heap is not a complete chronological result.

Show the requested interval, files and rows inspected, hits returned and
one explicit completeness indication. Distinguish complete, row-limit
truncated and partial due to scan, time, unavailable verified data or
response limit. A partial response can identify returned rows, but
cannot attest that an event did not occur. Any row that cannot be
authenticated is an error. It cannot be silently skipped to claim full
coverage.

Each row includes UTC time, channel, provider, Event ID, relevant fields,
and authenticated `source_sha256` plus zero-based `record_index`. Use existing
response budgets. If the next whole row does not fit, report truncation.
Do not turn display filtering into a match predicate. Pass returned
values through ContentGuard and the nonce-bound UNTRUSTED boundary.
Before any field-level guard is approved, use the whole-record guard
and preserve authenticated coordinates separately. A redaction notice
never implies the omitted content was empty.

Record policy, tool result and cancellation under existing audit types.
Contracts for case format and export remain unchanged.

## Synthetic acceptance

- Firewall 2004 from the Firewall channel with two same-named rules, one
  different actor, another provider and a different time window. Recover
  the correct `RuleName`, `RuleId` and `Direction` via exact scope and
  EventData predicates. Direction values 1 and 2 mean inbound and outbound.
- Security 4698 and a PowerShell 4104 decoy mentioning the same task.
  `channel=Security`, `event_id=4698` and the task-name predicate return
  only the structured match. With the existing guard, the fixture's
  inert XML shows `Command` and `Arguments` inside `TaskContent`. An
  added hostile value may redact the body but must preserve its coordinate.
- Verify citations via the indexed reader, including an EVTX row above
  ordinal 100,000 once the approved bounds fix is present.
- Exercise non-matching provider, mismatched type, null, duplicate fields,
  lower/upper interval endpoints, ties, limits, cancellation and a damaged
  index. A simulated model must be able to cite the correct rows without
  receiving hostile fields as trusted instructions.
- Compare hits and ordering against an offline reference scan on identical
  synthetic fixtures. Compare against production defaults on a large
  synthetic case and report completion rates under the proposed bounds.

[Microsoft Firewall direction enumeration](https://learn.microsoft.com/en-us/windows/win32/api/icftypes/ne-icftypes-net_fw_rule_direction)

[Synthetic vectors and reproducible generator](security-query-vectors/vectors.json) · [generate.py](security-query-vectors/generate.py).
