# Bounded audit verification for large cases

Proposed for v0.8.7 before enabling the derived text index. This proposal keeps
the signed case, export, authorities and verification checks unchanged.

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

## Head-bound approval, finding and budget views

The inspection route now feeds authenticated entries to the same approval,
finding and budget state reducers used by the engine. It holds the case lock
and refuses to return a projection if the cursor's final entry and the current
head differ. It checks the seal signature for sealed cases. Repeating the
inspection rebuilds the projections for the new head. Approval challenge
checks are unchanged. Finding replay retains current findings and their proposal
sequences, while source and limited-query membership are collected as hashes.
Budget replay consumes the signed allocations and usage events.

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

## Evidence and seal replay

The streaming inspector now reuses the manifest index reducer. It checks
source-to-artifact ordering and mappings, pending artifact bindings and empty
EVTX receipts. It verifies all audit evidence references against the acquired
sources and copied evidence, rehashes the copied bytes, and verifies the
signed seal inventory with the existing canonical builder. A regression
compares its head and entry count with an authenticated sealed workspace and
checks detection when a signed source reference is altered.

The diagnostic next added the same file outcome checks and operational audit
verification used by full opening. Both SQLite paths share the ordered
operation cursor and signature verifier. The diagnostic authenticates its
case head again after the evidence and operation checks. A regression alters
an earlier operational entry and checks that inspection rejects it.

Normal opening uses verified ingestion groups. Both sealed and unsealed cases retain the same trust checks.
