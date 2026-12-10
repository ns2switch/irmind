# Single-pass CloudTrail acquisition contract · v0.8.8

[Español](../es/development/cloudtrail-single-pass-contract.md)

Approved for v0.8.8 with the file identity checks below. Keep case 8, V12,
the existing signed source and Parquet identities, and the original record
numbering. The contract applies to the local gzip CloudTrail
path. It requires a working private spool when the final source hash is not yet
known or when the input rows arrive out of order.

## Acquire and project from the same stream

1. Open a regular file beneath the authorised root without following links.
   Capture a local acquisition snapshot of device or volume, inode or equivalent
   file ID, length and modification time at the highest supported precision.
   Include a change token where available. Pin this handle. Feed any detection prefix into the same buffered
   stream from byte zero. Hash every compressed byte, count compressed bytes and
   feed exactly those bytes to the streaming, multi-member gzip decoder. Record
   the expanded byte count in the same decoder feeding the bounded JSON parser.
2. Write unsigned intermediate rows into a private, quota-bound transaction spool
   labelled by a provisional source slot and immutable source ordinal. Parse and
   map once. The existing ordinal and ordering key become final only after the
   compressed SHA-256 is available. If sorting is needed, sort or merge the spool
   using that key and retain the original ordinals. Never replay the original to
   recover from ordering changes. Optional copied originals receive the same
   compressed bytes through the stream tee, under the copy quota.
3. Require clean JSON termination, end of input and validation of every gzip
   member and trailer, including CRC and per-member size. Compare total bytes to
   the opened length and enforce the existing 50 GiB decoded ceiling. Record a
   second snapshot from the same descriptor immediately after the pass. On a
   change, discard the projection and any tentative copy. Keep the file pending
   for retry with the fixed error `Source changed during acquisition.`
   Finish source and artifact manifests only after these gates
   succeed. Promote the eligible staged artifacts and source commitments in the
   existing order, with the current durability barriers and one atomic case
   transaction. Cites keep the source SHA-256 and ordinal. Cancellation and restart
   can discard uncommitted spools and resume from signed receipts as today.

If a late CRC or size check fails, discard all rows and any private copied blob
for that source, including rows from earlier valid members. Use the existing
failure result and group retry policy. Publish neither an index nor an accepted
acquisition for that input. Never skip a bad member and accept a partial delivery.
Use an interrupted publication test that checks the signed custody head and all
referenced files before and after a retry.

## What the receipt proves

The acquisition digest is computed from exactly the compressed stream that
produced the projection, including the validated gzip framing. Receipt path and
metadata identify the location and handle at capture. After reading, re-stat the
handle and securely resolve the recorded path beneath the same root immediately
before committing, comparing its identifier and change metadata to the handle.
Reject observable mutations, replacement, truncation, growth or vanished paths.
Do not treat metadata equality as proof of the current path's byte digest.

The current final re-read independently confirms the recorded path's bytes at its
last check. The single-pass receipt instead commits to the captured stream. It
cannot detect a same-length in-place writer that evades metadata checks, and
cannot prove that a live filesystem supplied a single point-in-time state. A
stable snapshot or write-excluding acquisition handle is necessary for that
stronger guarantee. An optional copy preserves exactly what was read. Without a
copy, later verification of the original path can report a mismatch or its
absence. `/verify <root>` in the TUI and `irmind verify <id> --source-root <root>`
on the command line still hash each original and compare it against the signed
acquisition SHA-256. Replay also hashes originals it consumes. Keep the existing
final re-read wherever the independent byte-at-location guarantee is required.
Removing it for the capture contract is the explicit custody change for review.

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

## Estimated improvement and acceptance

The 1,000-file trial read 194,733,307 compressed bytes per pass. The candidate
removes two full original passes, saving 389,466,614 B (2.00×), and one complete
inflation. Holding Parquet and other reads constant, 6.96× becomes 4.96× before
any additional spool reads. The observed 4.94 compressed MB/s corresponds to
about 39.4 seconds in the reference trial. At the same effective read cost, the
byte saving is 28.7% of aggregate reads. That percentage is an I/O estimate,
not a wall-clock prediction. Spool traffic, filesystem syncs and CPU remain on
the critical path. Re-measure transfer by descriptor, inflation, JSON mapping,
encoding, staging high-water mark, sync and end to end on the same fixtures,
including the realistic 10,000-source profile and 2, 4 and 8 workers. Compare
sealed citations and IDs on both paths, including a hostile same-size replacement.

## Implementation progress

Direct ingestion of uncopied CloudTrail gzip in this branch uses the digest
already confirmed by both admission and decoding. It checks the source
snapshot on the pinned decoder handle after decoding and reopens the recorded
path under the origin root immediately before the custody transaction.
Copied originals and other sources retain their existing byte verification.
Acquisition still includes the inflation preflight until provisional rows
and quota growth are connected to the single acquisition stream. Verification
against originals still hashes the current source bytes.

The streaming decoder now returns its captured digest, compressed byte count
and parse report together. The existing caller validates them before admission.
This prepares the provisional spool path, which still needs to bind deferred
record coordinates and enforce its growing space reservation. It does not
remove the remaining preflight or add a new custody proof.

The capture-spool prototype now obtains physical extents of up to 8 MiB before
appending an unsigned frame. Spools in the same capture group share one
bounded capacity and leave the configured filesystem headroom. The allocation
is checked again on growth. A denied extension prevents completion. The last
extent is truncated before its unused capacity is credited back. Tests cover a
shared-capacity denial, a retry after released space, and the digest of the
exact provisional bytes. This acceptance probe covers capture spools. The
production one-pass route still needs to pass the same budget through copied
originals, sort runs and final Parquet publication.

The private spool now replays one bounded frame at a time. It checks the
expected frame count, exact byte length and digest. A late CRC or changed
spool byte prevents the staged rows from being used and releases the space.
The replay test compares every captured frame with the canonical bytes of
the existing decoder, using the same authenticated source digest. The spool
is disposable work space and does not change the signed representation.

The replay experiment also reconstructs each typed source record with the
final SHA-256 from the single compressed capture. Tests compare canonical bytes
with the ordinary, prehashed decode and cover exact numeric lexemes,
nanosecond timestamps, absent timestamps and rejected ordinal changes. This
private frame uses the existing bounded JSON field codec. It parses the
temporary field representation a second time and still needs an end-to-end
volume measurement before being selected for production.

## Volume qualification of temporary representations

Single-worker release probe, three fresh passes of each mode on the same
synthetic 1,000-file profile. It contains 193,605,922 compressed bytes,
2,352,082,046 decoded bytes and 1,213,541 records. The probe covers acquisition,
JSON decode and optional spill. It excludes mapping, sorting, Parquet writing
and custody publication. All modes read each original once.

| Probe | Median seconds (range) | Compressed MB/s | Temporary bytes written and read, each |
| --- | ---: | ---: | ---: |
| Decode and hash only | 14.86 (14.03–21.97) | 13.03 | 0 |
| Replay typed rows through JSON | 40.59 (35.34–47.91) | 4.77 | 2,381,194,030 |
| Capture compressed bytes, then decode the private snapshot | 23.20 (14.20–23.57) | 8.34 | 193,605,922 |

The shared physical reservation is exercised with a captured source, a merge
run and a real Parquet writer. The typed-row JSON spill amplifies scratch I/O
12.30× per direction. The compressed-snapshot prototype keeps it at 1×. It
compares the open-file identity before and after the original read, then
recalculates the digest and checks the gzip CRC during decode of the snapshot.
Accept neither staged output nor changed bytes. The compressed variant is
a measured alternative. Production activation would require review of the
changed ordering between capture and decode and a full pipeline benchmark.
