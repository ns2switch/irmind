# Signed acquisition and indexing batches

[Español](../es/development/batch-acquisition-contract.md)

Proposal for v0.9, with a new case marker and export revision
(candidate case 9 and export V13). The exact outer envelope and audit-kind
codes need a second vector review before implementation.

## Acquisition

Inventory the whole selected tree using bounded, no-follow traversal.
Represent invalid paths and unstable or unreadable files as explicit
dispositions. For a readable file, hash the exact bytes from an open regular
file, bound size and outstanding work, and recheck identity and stability.
Hashing and path validation precede indexing. A file that changes while
being hashed gets a disposition and requires a later acquisition attempt.
A cancellation leaves an explicitly incomplete acquisition. A signed
completion commits the exact number of paths, bytes, outcomes and batches.
The analyst can seal an incomplete acquisition only if a future contract
defines that transition and its evidence limitations.

Each batch is a canonical, ordered table of source-relative path, observed
size, SHA-256 and disposition. Restrict paths to the existing safe UTF-8
relative path rules and sort by UTF-8 bytes. Reject duplicates across the
acquisition and a batch that does not start at its committed ordinal. For
the provisional vectors a batch has at most 1,024 entries. Use u32 big-endian
lengths for strings, u64 big-endian sizes and a one-byte disposition. A
failed acquisition uses presence flags for missing size or hash and a fixed
reason. A readable integrity companion retains its size and digest.

The signed batch header commits case identifier, acquisition identifier,
batch ordinal, first file ordinal, entry count and the Merkle root. Domain
separate leaves, binary parent nodes, an odd unpaired node and the root
header. The leaf commits the file ordinal and encoded entry. The final
acquisition header commits the ordered sequence of batch identities and
totals. The case chain authenticates both headers. The verifier derives the
tree shape from the entry count, checks the ordinal and rejects extra or
missing siblings even if a submitted proof happens to hash to a root.

Store the table and signed batch header in one durable SQLite transaction
in the case database. A normal batch receives one Analyst signature and
one commit barrier. Actual fsync syscall counts depend on SQLite's
checkpoint and filesystem behaviour. Keep durability for any separate
Parquet bytes published later. An interrupted or uncertain transaction
never advertises a batch as acquired until reconciliation confirms its
complete signed receipt.

## Indexing

Index verified batches in the background. Reopen each original under the
approved root and compare the hash and size before accepting projections.
Resume from signed results for the same file and decoder or mapping profile.
A rejected decoder, an empty source, a changed original and a successful
projection are distinct indexing outcomes. A signed indexing batch commits
one disposition and, where applicable, the row count and identities of
the source set and Parquet artifacts per file. Use the existing checks for
publication and exact row citations. Reordering priorities changes
scheduling only. Every acquired file remains in the queue until it has a
recorded indexing outcome.

The analyst can query indexed rows while work continues. Analyst views,
model tool metadata and reports carry acquired, indexed, pending and failed
counts and bytes. A partial query may cite a present row. Exact counts and
absence claims require completed relevant coverage. Sealing either requires
completed indexing or signs the exact pending and failed sets as
limitations, subject to approval of that sealing transition.

## Verification and export

Export the canonical batch tables, signed headers and ordered inventory
commitment in a dedicated section. Full verification checks all entries,
their roots, exact path inventory, result relationships, coverage and
artifact hashes. An individual proof carries the signed batch header,
leaf, ordered siblings and the anchoring acquisition header and signatures.
When original bytes are available, compare their hash and size with the
leaf. A valid proof for one file establishes membership of only that file.
An export without originals verifies the signed commitments and included
derivatives and identifies originals to be supplied separately.

The proposed case marker excludes prior cases under the pre-1.0 policy.
This design does not modify the v0.8.3 case or export.

[Deterministic provisional leaf and Merkle vectors](batch-acquisition-vectors.json)
