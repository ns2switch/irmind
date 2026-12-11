# Bounded audit verification for large cases

Proposed for v0.8.7 before enabling the derived text index. This proposal keeps
the signed case, export, authorities and verification checks unchanged.

## Measurements and paths

The sealed synthetic 80,000-source CloudTrail fixture has 172,220 case
entries. Their payloads occupy 565,453,440 bytes (539.26 MiB) before parsing
and allocation overhead. Parquet artifact bodies account for 309,981,916 B,
source manifests and record sets for 187,760,000 B, and mapping profiles and
runs for 67,711,010 B. In three fresh release processes, ordinary engine
opening had median peak RSS of 1.53 GiB and median elapsed time of 9.80 s.
The experimental Tantivy session reached 1.95 GiB.

| Operation | Materialization |
| --- | --- |
| TUI or RPC opening | Both run `open_case_unlocked`, which calls `verified_case_unlocked`. The latter reads `audit_log.entries` and constructs manifest, finding, seal and other verification state. The TUI takes the full vector in its workspace snapshot. |
| Verification and ingest checkpoints | `verify_unlocked_cancelable` constructs the same verified case. `verify_since_checkpoint` re-reads the entire audit even when checking signatures only after the checkpoint. `verify_indexed_read_prefix` also builds a full vector. |
| Approvals | `pending_requests_unlocked` consumes every entry for the scope history, open requests and their challenge signatures. Standalone approval commands can load the entries again after verifying the case. |
| Findings | `findings_unlocked` builds an evidence membership set from the entries, then replays finding transitions. The standalone command verifies and reads the ledger again. |
| Budget and model preparation | `case_budget_unlocked` loads a vector for `BudgetReplay`. An investigation also reads it for history, findings and detection counts. Turn usage and source-query allocations have separate replays. |

The storage layer already has `for_each_audit_entry`, which iterates a
consistent SQLite cursor in signed order. The main allocation occurs when
`AuditLog::entries` converts those rows into a vector and later readers retain
more projections or load another vector.

## Proposed opening path

1. Hold the existing case lock, open a read snapshot and record the selected
   case, expected signed head and seal state. Stream fixed-byte batches from
   SQLite. Run the existing case-root, sequence, predecessor, canonical
   digest, trusted-actor and strict signature checks on every entry. Bound
   parallel signature batches by bytes and the configured workers. Backpressure
   the cursor rather than holding all payloads. Stage any state privately.
2. Feed verified entries in order into the existing validators as incremental
   reducers. Keep current signed metadata, scope history needed by open
   approvals, verified challenge transitions, finding transitions, budget
   limits and reservations, committed usage, and the bounded conversation
   window. Carry enough state to validate later settlements and deny a
   mismatch. A kind filter may reduce a view only after every entry is verified.
3. Build the record bounds, artifact catalog, signed inventories and evidence
   membership as compact projections. Bound their memory with temporary
   SQLite tables if needed. Validate final references, copied evidence and
   the operational chain and verify the seal challenge and inventory before
   showing anything as verified. Retain the existing artifact verification at
   use. Publish the snapshot only for the same head under the lock. A
   concurrent change, cancellation or validation error discards it.
4. Give TUI audit history a page reader pinned to that verified snapshot. The
   ordinary workspace holds summaries and a bounded history instead of the
   full chain. Use the same reducers for RPC, read views and checkpoint
   extension. Invalidate a snapshot on a changed case, origin, signer set or
   head. For a sealed case, validate its seal on opening as today. For an
   extension, validate continuity from the authenticated in-memory head while
   preserving the existing checks. Explicit full verification and export
   traverse the complete history.
5. Give Tantivy the engine's verified catalog, retaining neither a second
   verified chain nor a second copy of the large metadata. Until the cache is
   authorized and ready, keep the authenticated Parquet route. Any future
   persisted summary is rebuildable. It requires its own integrity design and
   cannot establish a trusted head from a mutable database by itself.

The acceptance target is under 512 MiB RSS for the engine on the sealed and
unsealed 80,000-source profile, across three fresh release processes. Repeat
opening and queries after tool approvals, findings and budget transitions.
Compare decisions, pages, reports, catalog and seal with the existing path.
Test substituted keys, modified bodies, deleted/reordered entries, stale
heads, interrupted verification, missing evidence and concurrently appended
entries. Approvals and budget decisions must never use incomplete replay
state. Run the five distribution targets once the combined path meets its
memory target locally.

## Isolated signature qualification

The engine prototype now uses the SQLite cursor with the existing engine
signature check and a fixed payload bound. Three fresh release processes
read all 172,220 entries and authenticated the same sealed head. Median
peak RSS was 19,516 KiB (19,312–19,648) and elapsed time was 6.19 s
(5.73–7.89). A synthetic case test checks cancellation and modification of
a non-root signed payload. The inspector does not mark the case verified or
change its checkpoint. The ordinary opening path still runs all custody
reducers and the complete seal inventory check. The V12 verifier already
processes signature windows in batches of 4,096 entries or 16 MiB. Its
batching and streaming reducers are the natural implementation reference
for the remaining opening work.

## Head-bound approval, finding and budget views

The inspection route now feeds authenticated entries to the same approval,
finding and budget state reducers used by the engine. It holds the case lock
and refuses to return a projection if the cursor's final entry and the current
head differ. It checks the seal signature for sealed cases. Repeating the
inspection rebuilds the projections for the new head. Approval challenge
checks are unchanged. Finding replay retains current findings and their proposal
sequences, while source and limited-query membership are collected as hashes.
Budget replay consumes the signed allocations and usage events.

In three fresh release processes on the sealed 80,000-source fixture, the
inspect-and-project operation processed all 172,220 entries in 7.35, 6.03 and
6.05 seconds. The group reached 30,588 KiB RSS. The same-path regression
checks a new finding against an authenticated workspace, proves its head
changes, and rejects tampering before returning a projection. The fixture
itself has no finding or approval load. Further qualification needs cases
with populated approval, finding and budget histories.

This inspection does not replace full opening. The operational journals,
report checkpoints and a paged workspace audit view still need to share the
bounded path. The full-open RSS and latency acceptance criteria remain
pending.

The normal approval, finding and budget read entry points now consume the
same verified snapshot instead of reading and replaying the complete chain
a second time. This branch is based on the v0.8.6 candidate and contains no
Tantivy code or dependency. The separately linked test executable remains on
the prototype branch. The engine's capture of the full workspace audit and
the other custody reducers still need conversion.

Signature windows now carry the exact prior verified hash and global ordinal
into the next window. A batch has at most 4,096 entries and flushes before
adding an entry that would exceed 8 MiB. A record larger than the batch
threshold is checked alone, subject to the cursor's admission rules. Entries
are reduced in signed order after verification.
The SQLite cursor and window boundary use the same signature and predecessor
checks as the original prefix. Cancellation, modification and an append
are covered by the local custody regression tests.

| Operation on the same sealed synthetic case with four logical CPUs | Median | Range | Peak RSS, median |
| --- | ---: | ---: | ---: |
| Stream and project the verified audit | 3.16 s | 2.55–3.78 s | 38.05 MiB |
| Full workspace open with all existing verification | 12.05 s | 11.79–14.13 s | 1.53 GiB |

Both operations saw 172,220 entries in three fresh release processes. The
full-open time includes process startup and the workspace verification. Its
memory target is still unmet. These timings do not establish the percentage
change against the earlier full-open run, which used a different CPU affinity.


## Evidence and seal replay

The streaming inspector now reuses the manifest index reducer. It checks
source-to-artifact ordering and mappings, pending artifact bindings and empty
EVTX receipts. It verifies all audit evidence references against the acquired
sources and copied evidence, rehashes the copied bytes, and verifies the
signed seal inventory with the existing canonical builder. A regression
compares its head and entry count with an authenticated sealed workspace and
checks detection when a signed source reference is altered. The 38.05 MiB
projection measurement above was collected before adding these checks.


The diagnostic next added the same file outcome checks and operational audit
verification used by full opening. Both SQLite paths share the ordered
operation cursor and signature verifier. The diagnostic authenticates its
case head again after the evidence and operation checks. A regression alters
an earlier operational entry and checks that inspection rejects it.

The first version of the evidence inspector measured 11.95 s and 1,059,448
KiB RSS in the three sealed-case repeats. The full workspace measured 11.73 s
and 1,666,160 KiB RSS in the same trials. The raw payload window alone was
therefore not the main remaining allocation. The reducer now checks the
catalog using borrowed artifact metadata and only keeps owned copies for
callers that request them.

| Sealed 80,000-source case, three release processes | Median elapsed | Peak RSS, median (range) |
| --- | ---: | ---: |
| Stream evidence, seal, outcomes and operational checks with the borrowed catalog | 12.56 s | 592.63 MiB (591.89–593.00) |
| Ordinary workspace open with the borrowed catalog | 12.33 s | 1,377.88 MiB (1,377.17–1,378.48) |

The two rows use the same four logical CPUs. The preceding 1,059,448 KiB
figure used a different four-CPU affinity, so it only supports comparing
allocation sizes. Even the diagnostic still needs to reduce its retained
mapping-lineage state. Integrating a paged audit view and the remaining
custody reductions into normal opening is required before qualifying the
512 MiB and 20% criteria.

## Normal opening with verified ingestion groups

The regular local workspace opener now verifies the signed chain in bounded
windows and validates independent ingestion groups with the same manifest and
catalog checks. A kind-only SQLite preflight selects the complete path
for unsupported journals before decoding their bodies. This selection uses
no trusted state from the preflight. It took a median 0.14 s on the sealed
fixture. The opener holds the case lock, verifies the seal inventory and the
operational chain, and checks that the head is still current before returning
or recording the checkpoint. The workspace retains the source manifests,
ordinary conversation entries and the latest artifact marker. The TUI
tracks history by the signed sequence. The complete verification path
continues to cover journals and layouts outside the streaming replay grammar,
including report checkpoints, hooks, MCP, Sigma and cross-group dependencies.

The sealed synthetic 80,000-source fixture was opened by the regular
`Engine::open_case_workspace` entry point, using fresh release processes and
four pinned logical CPUs. Both executables used the same public trust anchor
and the same SQLite case. The SQLite file was read once before each timed
process, and candidate and reference runs alternated. The search cache was
inactive throughout. The timed interval includes the process start.

| Sealed opening | Full materialization | Verified ingestion groups |
| --- | ---: | ---: |
| Median peak RSS | 1,376.88 MiB | 229.48 MiB |
| RSS range | 1,376.80–1,377.86 MiB | 229.44–229.60 MiB |
| Median elapsed | 13.45 s | 13.37 s |
| Elapsed range | 13.19–13.58 s | 13.26–13.52 s |

Median latency fell by 0.6% and peak RSS fell by 83.3%. All 172,220
signatures remain part of the verification. The sparse workspace delivered
80,003 signed records to the caller. The test suite also checks that a normal
model turn with a local tool call remains on the bounded path and that a change
to an earlier signed entry invalidates opening. The measurement qualifies
initial engine opening for this shape of case. The full opening fallback and
later history refreshes still need separate memory qualification.

The unsealed measurement uses an independent synthetic copy containing the
172,219-entry verified prefix before the final seal. No signed entry was
regenerated. The probe pins the same public fingerprint and opens the case
as unsealed. The three release processes per variant use the same warm-up,
CPU set and alternating order as above.

| Unsealed opening | Full materialization | Verified ingestion groups |
| --- | ---: | ---: |
| Median peak RSS | 1,379.46 MiB | 205.03 MiB |
| RSS range | 1,379.11–1,379.80 MiB | 204.94–205.24 MiB |
| Median elapsed | 11.42 s | 11.14 s |
| Elapsed range | 10.50–11.52 s | 10.39–11.24 s |
