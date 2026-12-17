# Structured event query contract · v0.8.5 proposal

[Español](../es/development/event-query-contract.md)

Contract for approval. `event_query` is a read-only local case tool. It queries
existing authenticated data. The general shape takes the place of the model's
need to reach for event-specific text search. Keep the existing `evtx_query`
entry point and semantics for v0.8.4 callers. Do not claim support for fields
which need a new mapping, signed recipe, decoder or artifact schema. The proposal
keeps case 8, V12 and all current source and artifact identities at the contract
level. Adding a tool to a shared policy descriptor can change compiled mapping
identities. Measure all five manifests and obtain explicit approval before
implementing any affected identity change.

## Admission and arguments

Normal policy, case scope, tenant/host/time restrictions, tool budget and
cancellation apply. The model and analyst may read only the local case's
verified index. Subagent use needs a separately verified task view. No external
query, original-file read, write, approval or new acquisition is implicit.

Use scalar tool arguments, following the existing adapters. `predicates` and
`fields` are optional JSON-in-string arguments, which carry closed data only.
Unknown keys, duplicate keys at any depth, invalid UTF-8, control bytes,
noncanonical numbers and surplus arguments are rejected before evidence I/O.

| Argument | Proposed semantics |
| --- | --- |
| `from`, `to` | Required UTC RFC 3339, half-open `[from,to)`, at most seven days. Timestamp precision follows the authenticated row. |
| `source_sha256` | Exact canonical lowercase 64-digit hash from the signed source inventory. |
| `parser` | Exact authenticated decoder ID or source-family identifier from the case's catalog. `parser` and `source_sha256` are ANDed when both supplied. |
| `category`, `type`, `outcome` | CommonEvent category, type and outcome closed enums. Category/type check membership. `unknown` is the recorded outcome enum, never a guess about a missing projection. |
| `entity_kind`, `entity_value`, `entity_role` | Optional complete kind/value pair, with optional role. Use the existing typed entity matcher and normalisation (including canonical IP); reject invalid roles. Match the same observation for kind, value and role. |
| `predicates` | Array of up to four closed objects `{"field":"…","op":"eq|contains|range",…}`, max 8 KiB. Up to 512 UTF-8 bytes per scalar. `eq` and `contains` require exactly `value`; `range` requires inclusive `min` and exclusive `max`. |
| `fields` | Ordered unique field names, at most eight, max 2 KiB. Omission returns a fixed summary of authorised CommonEvent time, category, type and outcome plus the citation. |
| `order`, `limit` | `asc` or `desc`, default `asc`; 1–50 rows, default 20. The existing byte budget can lower the returned row count. |

Require one discriminator beyond the time range (`source_sha256`, `parser`,
category, type, outcome, entity or a field predicate). AND all predicates.
Validate the field against its declared type. `contains` is a literal,
case-sensitive text operation. `eq` is typed, with no text/number coercion.
`range` uses the ordering of a declared signed or unsigned integer, decimal
or timestamp; operands must have that exact type, valid precision and
`min < max`. No floating-point special values, locale ordering, regex, XPath,
recursive descent, array traversal or user-supplied SQL. A missing field is a
nonmatch; unverifiable or ambiguously typed fields contribute partial coverage
when the other predicates permit a match. Keep actual null distinct from
missing; either is a nonmatch for these operators.

## Authentication, projection and result

Use `common.<field>` only for fields named in the CommonEvent registry with
stable typed access. `source.<field>` addresses a declared scalar path in an
existing decoder-specific field table keyed by parser ID, version and source
schema. An initial table lists exported native paths for EVTX System and
EventData, Linux auth and syslog, CloudTrail, Entra sign-in/audit and flow logs.
Each entry names the exact existing indexed or authenticated decoded column,
its source type and permitted operations. An exact nested path uses discrete
ASCII identifier components of up to 64 bytes, at most six components. Resolve
one key at each level, with no fallbacks to serialized JSON or another parser.
An absent table or unsupported requested field is explicit coverage loss, with
no optimistic substitution. Recovering a field by reading the original is a
separate operation under the existing original-acquisition rules.

Prune by authenticated parser, source bindings, case scope and partitions.
Validate the case's signed artifact inventory and the bytes and row coordinate
read from each selected Parquet artifact. Origin comes from the authenticated
source binding. Keep a bounded heap keyed by `(timestamp, source_sha256,
record_index)` if the physical order does not prove that the requested order
can be directly consumed. Apply all mandatory case scope checks before learning
or reporting a match, including counts.

To prevent a query from becoming an oracle for a redacted value, evaluate
predicates driving any visible result against values that the evidence guard
permits for the caller. A value touched by redaction, a secret, or an
unavailable field is not comparable; it contributes to partial coverage
without revealing a match, its order, or the hidden original in counts or
errors. Use scope checks on the authenticated data internally. Screen the full
returned provenance record before display selection, so projection cannot
remove the context needed by ContentGuard to detect split cues. Return only
requested visible fields as escaped `UNTRUSTED_<nonce>` data. Keep verified
coordinates independent of screening. In v0.8.5 the guard changes require their
own approved contract. Until available, retain the current guard's conservative
verdicts and disclose the resulting coverage limits.

Return the requested interval, sort direction, verified sources/files and rows
inspected, the number of hits returned, and a closed completeness reason.
Suggested reasons: `complete`, `row_limit`, `response_limit`, `time_limit`,
`scan_limit`, `field_unavailable`, `index_incomplete`. A limit on rows indicates
more hits only when at least one additional hit was actually seen. More than one
partial reason may be shown in fixed priority order. Distinguish cancellation
from a partial result. A hash, schema or coordinate failure is a fixed integrity
error, not a miss. An absence or first/last claim requires a fully scanned and
verified search, or an authenticated proof that all unvisited rows are later or
earlier as applicable. Never promote absence based on partial output.

Default ceilings: 2 s of scan work after admission, 100,000 inspected rows,
128 MiB of decoded data, 16 MiB working memory and the existing per-tool byte
budget, all with bounded allocation and cancellation between files, groups and
rows. Keep an entire row coordinate intact when applying limits. Document and
benchmark the catalog/startup cost separately, including large cases and timeouts.
Use existing tool receipts, policy and cancellation audit kinds, leaving signed
formats unchanged.

## Synthetic acceptance and rollout

The SSH example selects a Linux auth source, category `authentication`,
`outcome=success`, an account entity, and `source.syslog.appname=sshd` plus
`source.sshd.method=password`, sorted ascending. Include an older password
failure, a key success, a success for a second account, a CloudTrail decoy, a
row exactly at `to`, and two tied verified rows. Field spellings in vectors are
proposed query names. If the current authenticated Linux projection lacks the
underlying method/service fields, use a stable extraction from authenticated
indexed original bytes and record that decision in the tables for review before
implementation. A mapping change needs separate approval.

Add samples from EVTX 4698 and 4719, CloudTrail, Entra and a flow log, narrow
string equality, missing/duplicate field, misleading nested text, range type
mismatch, redaction by a predicate, selected order ties, response clipping,
unauthenticated artifacts, cancellation and repeated query budgets. Compare
with an independent scan and resolve every returned citation via the existing
indexed route. Run the existing EVTX vectors unchanged. The model guide points
to structured retrieval when source, time, entities or fields are known and to
text search for exploration. Final qualification uses three runs per private
case: median at least 5/8 correct with supporting citations in the Windows
control, and a correct supported answer to the Linux SSH control.

[Synthetic vectors](v085-evidence-query-vectors/vectors.json) · [Generator](v085-evidence-query-vectors/generate.py).
