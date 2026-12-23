# Single-pass CloudTrail acquisition contract · v0.8.8

[Español](../es/development/cloudtrail-single-pass-contract.md)

Approved for v0.8.8 with the amended compressed capture and file identity
checks below. Keep case 8, V12, the existing signed source and Parquet identities,
and the original record numbering. This contract applies to local gzip
CloudTrail deliveries.

## Acquire once, then decode the authenticated private capture

1. Open a regular file beneath the authorized root without following links.
   Pin that descriptor and record device or volume, inode or equivalent
   file ID, byte length, modification time and any available change token.
   Read the original once from byte zero. Preserve any detection prefix in the
   stream. Compute SHA-256 and count bytes while writing the same compressed
   bytes to a temporary file within the case's private directory. Use
   restrictive file and directory permissions and reserve space before each
   write. Re-stat the open original immediately after reading. If its identity
   or metadata changes, or the byte count differs, discard the capture and leave
   the source pending with the fixed diagnostic `source hash mismatch`
2. Decode and project from the capture. In that pass recompute SHA-256 over
   the compressed bytes the decoder consumes and count them again. Require the
   acquisition digest and length, clean JSON termination, valid CRC and size
   trailers for every gzip member, and the existing 50 GiB decoded ceiling.
   Reject a digest or length mismatch with the same fixed acquisition
   diagnostic. Keep all projected rows private until these checks pass. Discard
   all rows on a late failure, including rows from otherwise valid earlier
   members. Sorting preserves the original ordinals and uses only private
   staged data.
3. Securely resolve the recorded original beneath the same root before
   committing and compare its identity and change metadata to the acquisition
   snapshot. A change discards the projection and leaves the source pending.
   Promote eligible artifacts using the existing durability barriers and
   signed transaction. Remove the private capture on publication, cancellation
   or rollback, and clean owned orphan staging after interruption. With
   `--copy-original`, promote that same verified capture to the existing
   content-addressed original location, with the current manifest and
   durability checks. The copy requires no second read of the original.

Unlinking a private temporary file removes its directory entry. Storage-level
erasure of underlying blocks depends on the filesystem and storage device.

## What the receipt proves

The signed acquisition digest commits to the captured compressed bytes that
produced the projection. The capture is authenticated during decode, and the
source path and metadata describe the original acquisition. Descriptor and
path identity checks detect observable mutation, replacement, truncation,
growth and disappearance.

This proof covers the exact stream received from the pinned descriptor.
A live source can evade detection if an in-place writer restores all observable
metadata, and the capture alone cannot establish that the stream represents a
single point-in-time filesystem state. A stable storage snapshot or a
write-excluding acquisition handle provides that stronger guarantee. A
retained copy preserves exactly the captured bytes. `/verify <root>` in the
TUI and `irmind verify <id> --source-root <root>` on the command line still hash
the current originals against the signed acquisition digests. The changed
ordering and replacement of the final byte-level read at the originating path
are approved for this capture route.

## Space without a decoded-size preflight

Reserve against a deterministic, checked upper bound for a bounded transaction
before each spool or copy allocation. Retain the 50 GiB decoded ceiling and
existing row, file, group and worker limits. Start with a small configured pool
whose reservation fits free space, coordinated across all workers. Track the
actual compressed bytes, inflated bytes, rows and estimated encoded size. Grow by
fixed extents before writing the corresponding bytes, or apply backpressure until
an existing extent is reusable. Include the peak overlap of the spool, sort runs,
final Parquet, optional original copy, durability headroom and concurrent workers.
Credit reclaimed space only after the filesystem has released it. A physically
reserved or size-limited staging volume is preferred where preallocation is
supported. Treat preallocation failure and external ENOSPC identically. Fail
before publication, clean staged files and report needed and available bytes.

This changes reserve-all-before-parse into reserve-before-each-private-write.
It does not guarantee there will be room to finish an unknown expansion while
other processes consume disk. Retain a hard admission option based on worst-case
bounds for environments that require that guarantee. Qualify against small
compressed bombs up to the actual decode limit, highly repetitive and wide rows,
low space in each phase, cancellation and requeue. Never use gzip ISIZE as an
upper bound for an untrusted file.

## What Parquet must still prove

`ArtifactSink::finish_cancelable` already counts and hashes the completed writer
stream after the footer and sync. It establishes the identity of those bytes.
`publish_mapped_files` currently reopens each destination with no-follow,
hashes the published file and checks the V3 schema and row count using its
footer. It detects a bad rename, stale destination, mutation or corrupt write.
Writer metadata already provides the expected row count and schema; that does
not authenticate a fresh open at the destination. A previously existing target
also must match its expected hash before reuse. Later readers and seal/export
verification still authenticate the bytes actually presented to them. Layout,
page indexes and row-coordinate validation are independent of byte identity.

Keep the final digest check for published artifacts unless a separately approved
retained-handle, immutable-staging and publication proof binds the writer bytes
and destination identity. Continue checking schema and row count and use footer
reads for that check. Instrument full sequential digest reads separately from
footer, page index and projected-column reads. The existing 711,724,238 B figure
lumps these reads together. It cannot establish how much is redundant.

## Implementation progress

The branch's direct local gzip ingestion path acquires the compressed source
into a named private capture. The acquisition SHA-256 and source descriptor
identity are recorded before using the capture. The mapped decoder rehashes
the compressed capture while parsing it. A changed capture header with a
valid CRC and unchanged content is rejected by the digest check. Before
committing, the path to the original is securely reopened to verify identity;
the projected original bytes are never read from it again in the successful
CloudTrail path.

With a copied original, the writer promotes the same temporary file and
checks the final copy against the acquisition digest. Without a copy, the
temporary capture is removed when the group releases it. Preparation and
publication failures discard temporary outputs. A regression checks original
replacement, a mutated capture, a valid copied digest on the same inode,
a bad late CRC, and a denied decoded-space admission.

The current candidate uses the shared physical reservation for capture,
normalized-row spools, mapping tuples, external sort runs and Parquet.
It inflates each capture once. The same decode counts expanded bytes,
checks SHA-256 and completes every gzip trailer. The decoded-byte ceiling
and per-source normalized-row limit still apply. The verified projection
is held in a private spool until it can be ordered and passed to the
Parquet writer. A disorder in record times no longer requires another
inflation. The group retains its mandatory free-space headroom and the
existing publication checks.

## Overlapping capture preparation with the ordered writer

Workers open and authenticate private captures, inflate, parse and map
different sources concurrently. The writer consumes source results in
canonical path order. A rendezvous channel per worker retains no extra
completed source. The existing worker and memory budgets still apply.

Each worker budgets 32 MiB for projected rows before handing them off
as typed values. The worker checks the same row and source size limits,
capture SHA-256, CRC and file identity before release. A source over the
memory bound, or one needing sort, uses the verified row spool. The
ordered writer alone allocates partitions, creates Parquet and commits
sources.
