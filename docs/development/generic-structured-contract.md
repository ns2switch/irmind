# Generic structured ingestion

[Español](../es/development/generic-structured-contract.md)

Proposal for v0.9 alongside source-profile qualification. A distinct parser
and fallback selection affect signed provenance. Final decoder identity,
bindings and export vectors require approval before implementation.

## Admission

Run existing format, companion and integrity recognisers first. The generic
reader handles structurally valid local JSON objects, top-level arrays of
objects, JSONL objects and CSV with a unique header. Detection uses a bounded
sample and the whole file is validated during streaming. A named profile
can select a declared envelope path. With multiple plausible arrays and
no such declaration, retain the top-level object as one row within bounds.
Keep a record's original source ordinal across errors and omitted blanks.
File and row dispositions use existing custody paths if their current
meaning suffices. Require a reviewed amendment if they cannot represent
the omissions accurately.

Reject excess sizes and nesting without truncating a row into a valid
record. Bound the raw row to the smaller of the selected reader's limit
and 64 KiB, depth to 12, 256 total nodes and at most 128 fields per row.
Limit keys to 128 UTF-8 bytes. Reject duplicate object or CSV header names,
bad UTF-8, unknown encodings and structural CSV errors. Count and surface
independent row failures. A malformed array that cannot be resynchronised
leaves an explicit file failure. A structurally valid mixed-type field is
searchable as its original value. It is not a typed inference. Keep every
ordinary quota, source identity rule and source recheck.

## Rows and inferred fields

Every admitted row is addressable by source SHA-256 and exact ordinal.
Provide raw records, text search and literal field predicates over
bounded typed values. Path traversal, regular expressions and evaluation
of expressions are outside the first profile. When viewing original
fields, apply ContentGuard and disclose partial coverage.

A fixed allowlist covers exact field spellings for timestamps, plus
canonical ISO 8601 with an explicit zone and epoch with an explicit unit.
Bare epoch values are admitted only when one configured unit and date
range determines a single interpretation. A disagreement between
candidate fields, missing time zone or inconsistent unit leaves the row
untimed and searchable. Show the original value and the chosen inference.

The entity candidate allowlist covers typed IP, user, host, domain, hash,
URL and email fields. Require exact syntax and role-neutral reporting.
Link and URL values stay inert. Windows placeholders, empty values and
unknown roles remain absent. Inferred candidates stay separate from
confirmed graph entities, and a field-name or syntax match supplies no
evidence of account ownership, network direction or successful
authentication. The view and model label these records “generic structured”.
Category and outcome remain unknown. Generic rows do not raise forensic
category coverage.

## Promotion and acceptance

A later declarative mapping can reproject a verified source record set if
it authenticates the same records, ordinals and mapping admissibility.
The new derived generation must commit its mapping identity and retain
the prior claim links. The first release can require a new explicit
ingestion if the existing signed model cannot express this promotion safely.

Test six synthetic schemas for mail, network summaries, indicators,
vulnerabilities, ledger activity and assessment results. Compare exact
row coordinates, query results, unknown category and outcome, candidates
and timestamp precision. The negative vectors cover huge keys, excessive
nesting, duplicate names, mixed types and ambiguous time. The acquisition
benchmark includes a large structured source and all ordinary authentication,
reconstruction and export checks.

[Machine-readable synthetic examples](generic-structured-vectors.json)
