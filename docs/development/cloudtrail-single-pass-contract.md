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
Reject staged output when the captured bytes differ. The amended ordering is
approved. Full pipeline qualification remains required.

## Earlier full ingestion measurement

The release phase harness ran the direct acquisition, JSON decode, mapping,
ordering, Parquet writing, artifact checks and signed custody for all 10,000
generated deliveries, with four logical CPUs and a fresh synthetic case each
time. The corpus contains 1,935,022,600 compressed bytes, 23,556,572,600 decoded
bytes and 12,144,213 input records. The harness explicitly selects the
CloudTrail decoder. Its timings exclude CLI format discovery, seal and export.

| Run | Ingest wall time | Compressed MB/s | Decoded MB/s |
| --- | ---: | ---: | ---: |
| 1 | 554.05 s | 3.49 | 42.52 |
| 2 | 439.77 s | 4.40 | 53.57 |
| 3 | 386.63 s | 5.00 | 60.93 |
| Median | 439.77 s | 4.40 | 53.57 |

Each trial admitted all sources. The median admission phase did 14.86
cumulative seconds of preliminary CRC and expansion measurement. The measured
parser stage needed 168.71 cumulative seconds without its callbacks. These
timers overlap across workers and with output writing. The largest
improvement still depends on replacing the preliminary private inflation
and coordinating the reservations for all derived writes. The median does
not meet the throughput objective.

Reproduce with `generate_cloudtrail_volume.py` and the ignored release test
`benchmark_cloudtrail_volume_phases`. Set `IRMIND_BENCH_CLOUDTRAIL_FILES=10000`,
`IRMIND_BENCH_CLOUDTRAIL_WORKERS=4` and set
`IRMIND_BENCH_CLOUDTRAIL_ROOT` to the generated evidence directory. Use
four pinned logical CPUs for comparison.

## Shared temporary quota prototype

The first prototype adds physical Parquet allocation to the same quota as
the compressed capture. On the first 1,000 sources of the realistic
profile (194,733,307 compressed bytes), three runs per variant on four pinned
logical CPUs gave the following full ingestion times.

| Variant | Median (range) | Compressed MB/s |
| --- | ---: | ---: |
| Private capture | 33.49 s (33.21–37.89) | 5.81 |
| Private capture and shared Parquet allocation | 33.78 s (33.28–33.91) | 5.77 |

The extended prototype also uses the shared quota for normalized rows,
external sort runs and mapping tuples. Those additions are not included
in the timing table. The quota releases temporary allocations with their
files and checks physical capacity before writing. Until the input byte
ceiling can be checked in the decoding pass, the private expansion preflight
is still required.

The extended shared-quota prototype also completed three fresh full runs
of the 10,000-source profile on four logical CPUs. These runs include
all the temporary writers listed above, mapped Parquet and custody.

| Run | Ingest wall time | Compressed MB/s | Decoded MB/s |
| --- | ---: | ---: | ---: |
| 1 | 395.97 s | 4.89 | 59.49 |
| 2 | 369.13 s | 5.24 | 63.82 |
| 3 | 361.68 s | 5.35 | 65.13 |
| Median | 369.13 s | 5.24 | 63.82 |

All 10,000 sources were admitted in each run. The two sets of full timings
were collected in separate groups of trials. They show achievable throughput
for each implementation and do not isolate the cost of the quota. Both
versions still inflate the private capture in preflight and during decode.

## Controlled storage latency and CPU phases

The single-inflation candidate was measured in release mode on four pinned
logical CPUs. Each run ingested the same systematic sample of 1,000 sources
from the 10,000-source profile into a fresh case. The sample contains
194,733,307 compressed bytes and 2,370,837,087 decoded bytes. Each successful
run asserted 1,000 capture decode calls and zero bytes read by the old
expansion preflight. The reverse-order fixture also confirms the original
ordinals with one inflation and a verified custody chain.

The slower-storage condition adds 2 ms after each successful real `fsync`
or `fdatasync` via `scripts/benchmark_cloudtrail_sync_delay.c` on Linux.
Each run delayed 368 `fsync` calls. There were no `fdatasync` calls. This
models acquisition and case storage with higher sync latency. Transfer and
seek bandwidth remain native. Use the same binary and set `LD_PRELOAD` only
for the synthetic benchmark subprocess. Build the harness with
`cc -O2 -Wall -Wextra -Werror -fPIC -shared scripts/benchmark_cloudtrail_sync_delay.c -o "$scratch/sync-delay.so" -ldl -pthread`.

| Median of three | Native | 2 ms per sync |
| --- | ---: | ---: |
| Ingest, median (range) | 64.57 s (62.15–83.94) | 67.82 s (66.41–70.78) |
| Compressed throughput | 3.02 MB/s | 2.87 MB/s |
| Decoded throughput | 36.72 MB/s | 34.96 MB/s |
| Capture and acquisition hash, CPU | 0.58 s | 0.59 s |
| Decode, map and stage rows, CPU | 58.42 s | 64.19 s |
| Replay rows and write Parquet, CPU | 36.33 s | 39.29 s |
| Decoder outside its callbacks, elapsed across workers | 17.72 s | 17.65 s |
| Parquet file sync, elapsed | 1.28 s | 2.08 s |
| Custody signatures, elapsed | 0.031 s | 0.032 s |

CPU is the sum of participating thread runtime. Stage and callback timings
can overlap and their totals do not predict the elapsed time. The ordinary
sample took the ordered route and needed no external sort. The observed
increase in Parquet sync time is consistent with the injected waits.
The elapsed ranges overlap. The replay still materializes and re-reads
normalized JSON rows before writing Parquet. The CPU profile calls for
measuring that materialization separately from Parquet encoding and for
overlapping preparation with the ordered writer before selecting the
throughput candidate.

In a separate calibration over the same 1,000 files, the existing gzip
reader inflated and CRC-checked 2.37 GB without parsing records. It used
1.21 s of CPU (1.20–1.23 s in three release runs). Use
`IRMIND_BENCH_CLOUDTRAIL_INFLATE_CALIBRATION=1` with the phase benchmark to
reproduce it. This isolated rate is useful for ranking costs. The live
decoder combines gzip and JSON parsing with a different read pattern.

## Full-volume qualification with one inflation

Three fresh release cases on four pinned logical CPUs each ingested all
10,000 synthetic gzip files (1,935,022,600 compressed bytes and
23,556,572,600 decoded bytes). Each trial counted 10,000 capture decode
calls and zero bytes through the expansion preflight. The timed interval
includes mapping, ordering, Parquet writing, artifact checks and signed
custody. It excludes CLI format discovery, seal and export.

| Trial | Ingest seconds | Compressed MB/s | Decoded MB/s |
| --- | ---: | ---: | ---: |
| 1 | 653.19 | 2.96 | 36.06 |
| 2 | 677.92 | 2.85 | 34.75 |
| 3 | 613.44 | 3.15 | 38.40 |
| Median | 653.19 | 2.96 | 36.06 |

Thread CPU medians were 5.14 s for acquisition and its hash,
540.63 s for decoding, mapping and temporary rows, and
323.18 s for replay and Parquet writing. The Parquet encode and I/O
counter measured 108.32 s elapsed across writers and file
sync measured 21.55 s elapsed. Signing used 0.271 s elapsed
and audit append 1.56 s. No external sort was needed on this
volume fixture. CPU counters accumulate across threads and nested phases.

The full-volume median is below the earlier 5.24 compressed MB/s and the
8.5 MB/s minimum. Those throughput measurements come from separate series.
Reusing the case directory and row read buffer reduces the cost of replay,
while serial JSON replay and Parquet remain substantial. Pipeline bounded
preparation with the ordered writer and qualify the cost of typed staging
before selecting a throughput candidate.

## Overlapping capture preparation with the ordered writer

Workers open and authenticate private captures, inflate, parse and map
different sources concurrently. The writer consumes source results in
canonical path order. A rendezvous channel per worker retains no extra
completed source. The existing worker and memory budgets still apply.
The eight-CPU run can use seven decode workers because the 4 GiB
configuration reserves memory for the ordered writer.

Each worker budgets 32 MiB for projected rows before handing them off
as typed values. The worker checks the same row and source size limits,
capture SHA-256, CRC and file identity before release. A source over the
memory bound, or one needing sort, uses the verified row spool. The
ordered writer alone allocates partitions, creates Parquet and commits
sources.

The comparison uses fresh release cases and a systematic 1,000-file
sample for scaling. The sample contains 194,733,307 compressed bytes and
2,370,837,087 decoded bytes. The full-volume runs use the same
10,000-file corpus as above and a fixed budget of four CPUs. Each run
counts one capture decode per source and zero compressed bytes through
preflight. The regression with mixed-order CloudTrail sources compares
all signed entries and Parquet identities at worker caps 1, 2, 4 and 256
and verifies the rebuilt artifacts.

| Profile | CPUs | Peak decode workers | Receive-to-commit wall time, median (range) | Compressed MB/s | Decoded MB/s | Mean occupied cores, median |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1,000 files | 2 | 2 | 45.34 s (44.61–50.63) | 4.29 | 52.29 | 1.76 |
| 1,000 files | 4 | 4 | 40.37 s (40.16–40.60) | 4.82 | 58.72 | 2.28 |
| 1,000 files | 8 | 7 | 34.96 s (32.55–38.40) | 5.57 | 67.81 | 2.50 |
| 10,000 files | 4 | 4 | 395.93 s (353.53–405.60) | 4.89 | 59.50 | 2.02 |

The times above include the benchmark process startup and publication
of signed ingests. A separate three-run spot check of the v0.8.6 release
code with the same 1,000 files and four CPUs reached a median 3.30
compressed MB/s (59.03 s, range 51.15–62.60). The elapsed runs were not
interleaved. The 10,000-file result improves on the preceding 2.96 MB/s
single-inflation result and the earlier 4.40 MB/s capture route. It is
about 7% below the earlier 5.24 MB/s shared-quota prototype and remains
below both the 8.5 MB/s and 3.5-core targets.

In the 10,000-file comparison, acquisition and hash used 4.25 CPU
seconds, decoding and mapping used 506.73, and replay plus Parquet used
228.65, versus 323.18 CPU seconds for replay and Parquet before the change.
352 sources used the row spool. The remaining 9,648 passed typed rows
directly to the writer. Spool use includes the size-bound case. The volume
fixture did not need an external sort. Decompression in isolation took
approximately 1.21 CPU seconds per 1,000 files in the calibration above.

The input-open stage took 1.85 accumulated seconds and the quota mutex
took 0.33 seconds of wait and 2.29 seconds held. Producer handoff waits
totaled 934.89 seconds across up to four workers. The writer waited
104.19 seconds for the next source in signed order. These durations
overlap and producer time must not be added to wall time. Parquet
encoding and I/O took 120.25 seconds and file synchronization 19.36
seconds. The signed commit and file sync costs do not explain the idle
worker time. The old shared-quota run had more inflations but a different
decode-to-writer handoff, so its throughput difference does not isolate
the cost of capture, quota or gzip. A single Parquet writer still performs
row grouping, table preparation and encoding sequentially. Preparing
the independent work in parallel while preserving the ordered writer's
output is the remaining opportunity.

The selected pipeline also repeated the 1,000-file sample on four CPUs
with the 2 ms sync delay. Three alternating pairs gave a native median
of 34.28 s (33.88–35.91) and a delayed median of 34.74 s (34.24–34.75).
The delay applied to 368 fsync calls in each run. Parquet sync time
increased from 4.91 to 5.21 s at the median. The elapsed ranges
overlap. This exercise changes sync latency, while read and write
transfer rates remain native.
