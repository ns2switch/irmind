# Case 9 acquisition and V13 wire review

[Español](../es/development/acquisition-v13-wire.md)

Second review of the approved acquisition design. This proposal covers the
new audit payloads, the additional export section and individual membership
proofs. The transition for sealing with incomplete indexing remains a separate
contract. The vectors exercise the new sections and audit digest inputs. They
are not complete sealed archives.

## Shared encoding

All lengths, counts and ordinals are unsigned big-endian integers. `field(x)`
is a `u32` byte length followed by `x`. `frame(x)` is a `u64` byte length
followed by `x` and uses the existing 1 MiB metadata-frame cap. UUIDs in these
payloads use 16 network-order bytes each, with the case first and the acquisition
second. Hashes inside payloads are raw SHA-256, 32 bytes. `H` is SHA-256 of
the listed bytes in order. All ASCII domains below include one final NUL.

Case marker 9 and `IRMIND-EXPORT-V13\0` replace those of case 8 and V12.
The header uses the existing closed JSON fields and frame with `version=13`.
The case's signed entries keep `irmind-audit-v2\0` canonicalization and
Ed25519 over SHA-256 of the canonical entry. The three closed kind codes are
exact ASCII strings. Their payload string is lowercase hex of the binary body.
The actor is Analyst, the origin is `system`, and `evidence` is absent.

| Kind code | Domain before the case and acquisition UUIDs | Remaining bytes |
| --- | --- | --- |
| `acquisition-batch-v1` | `irmind-acquisition-batch-v1\0` | `u64` batch ordinal, `u64` first file ordinal, `u32` leaf count, root |
| `acquisition-complete-v1` | `irmind-acquisition-complete-v1\0` | Five `u64` values (files, observed bytes, readable, companions, failed), then `u32` batch count and each batch digest in ascending ordinal order |
| `acquisition-index-batch-v1` | `irmind-acquisition-index-batch-v1\0` | `u64` indexing-batch ordinal, completion digest, `u32` row count, row commitment |

A receipt digest is `H(binary body)`. The audit sequence, previous entry
hash and signer authenticate it separately. Batch and file ordinals start
at zero. A completion covers every batch exactly once, in order, and its
counts must match the reconstructed inventory. Observed bytes sum sizes
present in the leaves. An empty inventory has zero acquisition batches.

## Acquisition leaves and proofs

A leaf body is `u64(file ordinal) || field(UTF-8 relative path) || flags ||
optional u64(size) || optional hash || disposition || reason`. The flag byte
uses bit 0 for size and bit 1 for hash. Hash implies size. Code `0` is a
readable source with both values. Code `1` is a readable companion with both
values. Their reason is `0`. Code `2` is an acquisition failure with reason
`1` unreadable, `2` changed, or `3` size limit. A failed leaf never asserts
an accepted digest. A malformed or unrepresentable path cannot enter this
path table and prevents a completed inventory until explicitly resolved.

Each leaf hash is `H(irmind-acquisition-leaf-v1\0, body)`. Pair nodes use
`H(irmind-acquisition-pair-v1\0, left, right)`. An unpaired node uses
`H(irmind-acquisition-odd-v1\0, child)`. A one-leaf root is its leaf hash.
There is no zero-leaf batch. Files are globally ordered on UTF-8 bytes and
unique over the acquisition. Each batch carries 1 to 1,024 leaves and the
1 MiB framed byte cap may require closing it earlier. Both limits apply.

A proof starts with `irmind-acquisition-membership-v1\0`, batch digest,
`u64` file ordinal, `field(body)`, `u32` step count, then the steps. Code `0`
is a left sibling and `1` a right sibling, each followed by a raw hash.
Code `2` is an odd node with no hash. Derive direction and depth from the
signed batch range. Reject out-of-range ordinals, mismatched paths, extra
or missing steps and unanchored receipts. Resolve the batch digest to its
signed receipt and the ordered batch list in the signed completion.

## Indexing and the export section

Each indexing row has `u64` file ordinal, `u8` result, `u64` row count,
`u8` source-set presence, the optional raw set digest, `u32` artifact count
and each raw artifact digest in ascending order. Result codes are `0`
indexed, `1` valid empty, `2` decoder rejected, `3` original changed, `4`
acquisition failed and `5` companion. Only `0` permits a nonzero row count,
requires a source set and may reference artifacts. Bind the set to the same
leaf hash and prove the artifact lineage using existing checks. Completion
and file ordinal form the indexing key. Duplicate terminal dispositions are
invalid. A failed attempt can be retried under a separate approved transition.
The indexing row commitment is `H(irmind-acquisition-index-rows-v1\0,
field(row_0), ..., field(row_n))` in ascending file ordinal order.

After the existing runtime proofs, V13 adds `u64` acquisition table count,
then the tables, then `u64` indexing table count and the tables. Each table
is a `frame(receipt_digest || u32(row_count) || field(row_0) || ...)`.
Order each section by its signed receipt sequence. Require exact agreement
between the signed receipts and tables, counts and hashes. The ordinary
export tail rejects additional bytes after the new section.

[Reproducible V13 section, audit envelopes and Merkle vectors](acquisition-v13-vectors.json)
· [Independent Python generator](generate-acquisition-v13-vectors.py)
