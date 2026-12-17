# Large CloudTrail cases

## Signed report publication from the TUI

The release build used four logical CPUs and an already indexed synthetic case
with 80,000 sources. Timing starts at `/report save` and ends when the TUI has
the signed receipt and refreshed case view. Each pair publishes Markdown before
PDF, so the PDF path also verifies the preceding report. Each run starts from
the same case snapshot.

| Format | Previous median | Current runs | Current median |
| --- | ---: | --- | ---: |
| Markdown | 73.39 s | 18.54 s, 17.17 s, 17.14 s | 17.17 s |
| PDF | 103.17 s | 17.56 s, 17.53 s, 21.92 s | 17.56 s |

The engine authenticates a single case snapshot for planning, publication and
refresh. It compares the authenticated head to the latest audit entry again
under the case lock immediately before signing. Historical reports still have
their objects and citations checked. Checkpoints with the same verified
artifact and source inventory can share an in-memory catalog during one
operation. The receipt and proof format are unchanged.

December 8, 2026. Local release builds on Linux and ext4, pinned to four
logical CPUs, with the default three ingest workers. The synthetic AWSLogs
folder used four account identifiers, four regions and gzip objects with 10 to
500 records. In the 80,000-file profile the gzip files were 5,257 to 52,206
bytes. The source generator and the benchmark never use AWS or case data.
Run the [synthetic generator](../../../scripts/generate_cloudtrail_large_case.py)
with a new destination directory and a file count of 10000, 30000 or 80000.

| Files | Gzip bytes | Rows | Physical Parquet | v0.8.2 ingest | v0.8.2 TUI open |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 10,000 | 187,989,903 | 405,780 | 1,377 | 37.95 s | 7.66 s |
| 30,000 | 564,054,842 | 1,217,340 | 4,116 | 198.31 s | 42.79 s |
| 80,000 | 1,504,292,059 | 3,246,240 | 10,966 | 647.23 s | Over 120 s |

v0.8.2 committed all inputs at 30,000 and 80,000, then exited with code 1
when optional read authorization for originals exceeded its session cap.
The last open measurement stopped the terminal harness while waiting.
It did not observe the timing or error of the later Parquet scan.

The 80,000-file case committed 625 groups. The writer already batches up to
128 source bindings in a signed group. It writes separate event, entity and
co-observation files by partition and size. The output count depends on how
many distinct partitions have rows per group. Companion digests produce no
index rows. A source with no admitted rows contributes no index rows either.
The 10,966 Parquet files occupied 3,159,420,224 bytes.

The old TUI opened a 30-row timeline synchronously. It hashed matching event
files and read their authenticated footers before selecting rows. Loading
approvals and findings reverified the chain separately. In the scan phase the
10-second budget started after loading the signed catalog, so end-to-end
query times could exceed ten seconds with a successful exit. The current
limit of 8,192 matching Parquet files applies to a scan family rather than the
sum of all physical files in the case.

| Operation | 10,000 | 30,000 | 80,000 |
| --- | ---: | ---: | ---: |
| Timeline | 1.71 s | 4.80 s | 13.34 s |
| Text search | 1.92 s | 5.27 s | 14.30 s |
| Raw record | 1.59 s | 4.54 s | 14.73 s |
| Graph summary | 1.76 s | 4.98 s | 15.32 s |
| Report | 2.20 s | 12.07 s | 118.24 s |

These CLI measurements include startup and catalog verification. They
indicate ranges where latency matters. They do not establish an exact
partition count at which the scan deadline will fire.

At 80,000 inputs the syscall profiling run measured 12,074 `fsync` calls
and 169.17 accumulated seconds in them. It read 15.53 GB through `read` and
0.75 GB through `pread`. At 30,000 it recorded 4,540 `fsync` calls taking
74.15 accumulated seconds and read 5.83 GB through `read` plus 0.28 GB
through `pread`. These intervals are inclusive across workers. They are
not a disjoint decomposition of elapsed time. The discovery sample,
compressed admission and CRC pass, source hashing for cited rows, decode,
and original and Parquet checks explain why the reader consumes more than
the compressed input size. The profile does not isolate parser CPU, SHA-256,
signing, space reservation and Parquet writer CPU. Local compressed files
averaged 18.8 KB. Another installation's roughly 280 ms per file cannot be
attributed from this run alone.

## Recovery and patched ingestion

A fresh ingest on a build of the fix completed 80,000 of 80,000 files in
438.04 s with exit code 0, the same event count and identical Parquet
file counts and total bytes. The two ingest runs used different syscall
instrumentation and should not be treated as a calibrated speedup ratio.
The fix retains SHA-256, CRC checks, disk limits and repeat-source checks.
It indexes signed source bindings in memory and leaves the optional
original authorization cap intact. Indexed records remain available.

A v0.8.2 case interrupted at 3,840 committed files opened on the fix, was
verified against its originals and compacted into eight layout replacements.
The resumed command ingested the remaining 26,160 sources with exit code 0.
The signed audit contains 30,000 distinct source paths and 30,000 record sets.
A separate 30,000-file case produced 43 layout replacements. Layout compaction
keeps the signed parents. The 128-source binding bound and partition
compatibility limit how many physical files can be merged into each bundle.

The v0.8.2 case with 80,000 committed sources passed verification against
all its originals on the fix in 29.82 s. Seal took 40.54 s, exporting V12
70.43 s and independent verification of the signed export 22.46 s. The
verification authenticated 172,220 entries. These full operations have
different budgets from interactive scans.

## Interactive acceptance

On the latest local release build the 80,000-file unsealed case opened in
10.51 s. `/evidence` took 11.18 s from submission to its result card. The
cold CLI timeline and search were 9.58 s and 10.95 s. An indexed raw record
took 8.24 s, and the report took 9.38 s. With a one-second search scan budget
the command returned the typed scan deadline after 9.26 s total, including
startup and signed catalog verification. The sealed v0.8.2 case with
80,000 sources opened in 16.98 s and the resumed 30,000-source case in
3.94 s. The five-second opening target and the ten-second evidence and
search targets remain unmet at 80,000 sources. The full CloudTrail release
gate remains pending.

## Volume qualification

The new [volume generator](../../../scripts/generate_cloudtrail_volume.py)
produced 10,000 gzip files with 100 to 4,998 records per file. The median
file was 121,833 bytes, the p95 was 557,012, and the range was 8,830 to
3,090,523. The sample contained 1,935,022,600 compressed bytes,
23,556,572,600 decoded bytes and 12,144,213 records. Extrapolating the input
sample to 78,000 files gives about 15.09 GB compressed. The full-volume
profile was not run. Both release builds used four logical CPUs and separate
synthetic stores on the same local volume.

| Build | Ingest wall time | Files/s | Compressed MB/s | Decoded MB/s | Extrapolated wall time for 78,000 |
| --- | ---: | ---: | ---: | ---: | ---: |
| v0.8.2 | 446.36 s | 22.40 | 4.34 | 52.77 | 58.0 min |
| Combined gzip admission and acquisition hash | 464.85 s | 21.51 | 4.16 | 50.68 | 60.4 min |

Both runs accepted all inputs. MB is decimal. The candidate eliminated one
physical pass, as measured by 1,935,022,532 fewer `read` bytes. Its end-to-end
sample was slower. These single runs include different storage waits and
are not a stable latency comparison.

| Counter | v0.8.2 | Candidate |
| --- | ---: | ---: |
| Filesystem `read` and `pread64` bytes | 23,814,295,287 | 21,879,489,843 |
| Read amplification over compressed original bytes | 12.31× | 11.31× |
| `fsync` calls | 1,514 | 1,514 |
| Accumulated `fsync` wall time | 81.93 s | 110.12 s |

A successful gzip admission now hashes each compressed byte in the CRC and
size pass. Parsing rehashes the consumed original, and the precommit source
verification rechecks the original at its recorded path. Format samples and
all independently verified Parquet and custody reads are additional. The total
counter includes SQLite, Parquet and spools. Per-phase bytes for those reads
and disjoint parse, map and Parquet CPU remain unmeasured. In particular,
reducing original-source reads alone cannot deliver a 3× total-filesystem
ratio. The remaining reads require a separate profile.

This volume does not qualify at the 15 compressed MB/s target. The measured
rate requires about 60 minutes for the extrapolated size. Reducing the number
of source signatures with case 9 and V13 can cut custody overhead. The measured
rate also needs a faster record-processing and Parquet pipeline. At the
sample's 12.17:1 expansion, 15 compressed MB/s implies about 183 decoded MB/s.

### Read phases and measured stage times

For this ordered gzip corpus, each complete compressed pass accounts for
1,935,022,600 bytes. The two 64 KiB format samples account for 573,057,356
bytes each, limited by each file's size. The candidate reads 6,951,182,512
source bytes by this accounting. The combined CRC and first hash,
parser and second hash, and independent source recheck each read a complete
pass. The remaining 14,928,307,331 bytes in the aggregate syscall count
include artifact verification, SQLite and temporary-file reads. The syscall
counter does not distinguish those categories.

A release-mode phase harness sampled 1,000 files from the same directory,
acquired 194,733,307 compressed bytes and took 48.36 s across four logical
CPUs. It uses the actual decoder and CloudTrail mapping with timings on the
read and row callbacks and the existing custody and Parquet counters.

| Stage or counter | Accumulated seconds |
| --- | ---: |
| Gzip admission with CRC, deducting read and hash calls | 1.174 |
| Gzip admission read and hash calls | 0.112 |
| Decode including gzip and JSON, excluding the row callback | 16.988 |
| Read and hash within decode | 0.128 |
| Validating and mapping inputs | 13.063 |
| Projection | 8.982 |
| Encoding and writing Parquet | 10.249 |
| Parquet artifact hash | 0.491 |
| File synchronization | 22.729 |
| Ledger signing | 0.026 |
| Ledger append | 0.126 |

Timers are inclusive where one stage calls another and can overlap across
threads. The gzip-only CRC pass is measured separately. The JSON framing
and parse share the second gzip stream and are not an isolated CPU timer.
This sample indicates that a smaller number of ledger signatures alone
cannot close the performance gap. The fixture uses the CloudTrail mapping
profile directly and does not include interactive planning.

A second 1,000-file run used the ordinary CLI, and classified each
successful `read` and `pread64` by the open Linux file descriptor. It
completed in 51.34 s. Descriptor instrumentation adds overhead and these
figures describe byte volumes, not a clean throughput comparison.

| File class | Bytes read |
| --- | ---: |
| Original gzip files | 698,462,183 |
| Parquet | 1,419,364,439 |
| Spool and sort runs | 50,111,184 |
| SQLite | 30,045,320 |
| Other | 1,158 |
| Total | 2,197,984,284 |

With 194,733,307 compressed bytes, originals accounted for 3.59× and
Parquet for 7.29×. A target below 3× for all filesystem reads requires
reducing Parquet reads as well as avoiding redundant original probes. The
descriptor counts do not distinguish individual Parquet verification passes.

### Combined candidate

The local combined build includes the approved field guard, signed ingest
exit results, preventive model budget, exact-record bounds, #478 and #481.
Selected local tests passed for those changes. The selected Linux build
opened the pre-existing 80,000-file sealed case in 13.86 s and 11.59 s. The
unsealed case opened in 11.69 s, then in 9.97 s and 9.98 s on repeat runs.
It does not consistently meet the 10 s opening target. `/evidence` took
11.08 s. The no-match search completed in
17.24 s with the default 30 s scan budget. The sealed volume case opened in
6.62 s and completed the same no-match search in 9.46 s. Operation timings
are single runs. Full distribution qualification remains pending.

The volume fixture sealed in 4.67 s. V12 export took 97.42 s and independent
verification with the expected analyst fingerprint took 6.46 s for 21,525
signed entries. The combined build verified recorded originals and parent
artifacts on the 30,000-source v0.8.2 recovery case and published 35 layout
bundles in 17.49 s.

## v0.8.3 reliability qualification

Three independent release-mode executions per operation with four logical
CPUs. Values are wall seconds, including startup for CLI commands.
`/evidence` measures from submitting the command to its response. Search
uses a term absent from the dataset. Opening uses distinct sealed and
unsealed fixtures. The 10,000-file profile averages 193.5 KB per gzip.

| Operation | Default scan limit or qualification target | 80,000 runs | 80,000 median | 10,000 volume runs | 10,000 median |
| --- | ---: | --- | ---: | --- | ---: |
| Open unsealed | 15 s target | 12.80 / 12.56 / 13.26 | 12.80 | 1.39 / 1.39 / 1.38 | 1.39 |
| Open sealed | 15 s target | 12.83 / 13.95 / 15.55 | 13.95 | 1.59 / 1.59 / 1.59 | 1.59 |
| Evidence summary | 25 s target | 16.03 / 15.02 / 13.30 | 15.02 | 1.52 / 1.52 / 1.52 | 1.52 |
| Search, no match | 30 s limit | 14.96 / 14.01 / 11.36 | 14.01 | 8.43 / 8.36 / 8.35 | 8.36 |
| Timeline | 20 s limit | 11.25 / 11.95 / 9.72 | 11.25 | 2.34 / 2.33 / 2.32 | 2.33 |
| Indexed record | 20 s limit | 10.75 / 11.17 / 8.96 | 10.75 | 1.15 / 1.16 / 1.16 | 1.16 |
| Report | 20 s target | 12.83 / 14.04 / 11.59 | 12.83 | 1.46 / 1.45 / 1.46 | 1.46 |
| Seal | 30 s target | 19.59 / 21.54 / 18.97 | 19.59 | 3.43 / 2.39 / 2.42 | 2.42 |
| Verify export | 30 s target | 19.67 / 19.78 / 19.63 | 19.67 | 5.67 / 5.78 / 5.50 | 5.67 |

Targets for evidence summary, report, seal and export verification are
qualification targets. The CLI has no hard deadline on those custody
operations. The configured scan deadlines apply to Parquet work. All runs
finished. The medians for the timed scans have at least 30% headroom even
against end-to-end time. One sealed opening took 15.55 s. Queries and the
independent export verifier were measured on `4c0c42a0`. The follow-up
`157709a0` changes what the seal does with its already verified inventory.
Its seal median improved from 24.59 s to 19.59 s. Report text, signed case
formats and export verification rules stay unchanged.

On a private 1 GiB temporary filesystem, a 550 MiB test allocation left
enough space for the first 128 CloudTrail files. The next group stopped with
exit 1, reporting 796,356,208 bytes required and 494,940,160 available. The
operational log recorded the capacity failure and no temporary files remained.
After releasing the allocation, exactly 128 new source manifests were added.
The original signed prefix was byte-for-byte unchanged. All 256 originals,
the seal and independent V12 verification passed.

A separate v0.8.2 process received SIGINT after the database showed 384
committed sources out of 4,096. On v0.8.3, `case reindex` verified the signed
history and originals. The compact fixture needed no layout replacements.
`ingest` added only the missing 3,712 sources. The signed prefix remained
identical. Full source verification, seal and independent V12 verification
passed. The earlier 30,000-source trial also exercised layout replacements.

A process interruption test stopped a child after Parquet publication and
in a separate run after the signed commit. Both cases reopened and verified
their committed artifacts. After an interruption before the commit, reindex
and ingest signed only the pending source once its regenerated Parquet
matched the existing file by path, size and SHA-256. A changed byte in the
unsigned file stopped the retry and left the signed prefix intact.

## CLI record display with field screening

The measured command reads one indexed record from the sealed 80,000-source
fixture on four logical CPUs. Trials alternated the binaries and each process
opened the same case afresh.

| Implementation | Three runs | Median |
| --- | --- | --- |
| v0.8.3 CLI | 8.41 s, 8.35 s, 8.26 s | 8.35 s |
| Authenticated field screening | 8.05 s, 8.02 s, 8.00 s | 8.02 s |

The first field-screening trial authenticated the full case and then
independently rebuilt the signed query catalog. It took 18.38 s at the median.
The final reader authenticates the signed ledger and operation prefix, checks
the case and seal head, and uses that prefix to resolve the committed artifact
and exact row. The displayed source hash and ordinal stay outside the
nonce-delimited untrusted body. A regression test changes signed source
metadata in a synthetic case and verifies rejection.

## v0.8.4 worker baseline

The release-mode phase harness processed the same representative 1,000
files at every worker cap, with 194,733,307 compressed bytes and
2,370,837,087 decoded bytes. Trials alternated the CPU caps. The benchmark
sets `IRMIND_BENCH_CLOUDTRAIL_WORKERS` to the corresponding cap and pins the
process to that many CPUs. The 8-CPU run is still limited to seven workers by
the existing 4 GiB operation budget, which reserves 512 MiB for the coordinator.
Only the 8-CPU set spans two sockets in the test environment.

| CPUs and configured cap | Wall seconds | Median | Files/s | Compressed MB/s | Decoded MB/s | Cumulative file sync median |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 2 | 44.84 / 53.05 / 49.57 | 49.57 | 20.17 | 3.93 | 47.82 | 11.42 s |
| 4 | 35.23 / 38.25 / 41.23 | 38.25 | 26.15 | 5.09 | 61.99 | 17.92 s |
| 8 | 36.49 / 35.96 / 33.13 | 35.96 | 27.81 | 5.41 | 65.92 | 24.95 s |

These are baselines for subsequent one-change comparisons. The harness
uses the measured decoder, mapping, Parquet writer and custody path. It
does not include folder format selection. File sync times overlap across
workers and are not additive with the elapsed ingest time. The targets of
8.5 and 15 compressed MB/s remain higher than the measured throughput.

The current signed mapping profile and artifact binding codecs each cap a
group at 128 sources. A change to that bound needs a format review. A
separate durability trial should measure synchronization of the affected
directories once per batch, including parent directories created in that
batch, and verify recovery on both sides of the signed commit.

### Directory synchronization trial

The trial keeps one synchronization per output file and flushes each
affected directory once per group, child before parent, before signing.
It also batches the directory flush for retained original copies. On the
same 1,000-file sample with four CPUs and no original copies, the three
times were 45.58, 44.36 and 43.62 s. The median was 44.36 s, or 4.39 MB/s
compressed and 53.45 MB/s decoded. The median time rose 16% from the
38.25 s baseline. The comparison isolates directory durability at the
same Parquet file count. The trial's cumulative synchronization timer
counts file and directory flushes. The baseline counts file flushes.

Cancellation, rollback before signing, and error publication tests passed.
A child process also exited without running cleanup immediately after
publication, and in a separate run immediately after the signed commit.
Reopening preserved the signed prefix byte for byte and verified every
committed artifact. These tests exercise process interruption. The
throughput target is at least 8.5 MB/s.

### Reuse the gzip admission prefix

The gzip admission pass now retains the existing 64 KiB format sample while
it hashes the compressed bytes and verifies the CRC. The sample is used only
after a successful admission. A group can retain up to 8 MiB of prefixes
within its coordinator allowance. The decoder and publication stages
still verify the complete original. A regression test changes the gzip
timestamp after admission without changing the size, CRC or decoded bytes.
The ingest fails with a source hash mismatch.

The same 1,000-file release-mode phase harness ran three times per variant
in alternating order, on four CPUs, with read and pread64 instrumentation.
It exercises custody and the Parquet writer. Folder detection is outside
the harness and may read a separate sample.

| Metric | Before | With admission prefix |
| --- | ---: | ---: |
| Wall time, three runs | 40.73 / 36.45 / 45.82 s | 36.55 / 40.35 / 38.42 s |
| Median time | 40.73 s | 38.42 s |
| Compressed throughput at the median | 4.78 MB/s | 5.07 MB/s |
| Decoded throughput at the median | 58.21 MB/s | 61.71 MB/s |
| Originals read | 641,331,052 B | 584,199,921 B |
| Parquet read | 711,724,238 B | 711,724,238 B |
| Total bytes read per compressed input byte | 7.25 | 6.96 |

Every trial saved exactly 57,131,131 bytes of original probes, the sum of
the bounded prefixes. The time ranges overlap. The original bytes account
for exactly three full passes in this harness. Reaching the total-read and
throughput targets also requires work on Parquet and the ingestion pipeline.

### Parquet dictionary trial for event text

The trial disabled dictionary encoding for the `text` column of the
event artifacts. Snappy, row-group sizes, the entity and co-observation
writers, synchronization and custody checks used their baseline settings.
The four-CPU release harness processed 1,000 sources with 194,733,307
compressed bytes and 2,370,837,087 decoded bytes. Three runs per configuration
alternated order within each pair.

| Metric | Baseline | Event text without dictionary |
| --- | ---: | ---: |
| Wall time, three runs | 38.66 / 36.28 / 44.40 s | 41.86 / 42.92 / 41.62 s |
| Median time | 38.66 s | 41.86 s |
| Compressed throughput at the median | 5.04 MB/s | 4.65 MB/s |
| Decoded throughput at the median | 61.33 MB/s | 56.63 MB/s |
| Median cumulative Parquet encoding and I/O | 10.96 s | 11.24 s |
| Median cumulative file synchronization | 12.52 s | 23.80 s |

All six ingests completed. The median wall time rose 8.3%, with overlapping
ranges and variable file synchronization. Keep dictionary encoding for event
text. This trial leaves the writer and mapping identities unchanged.

### Maximum Parquet row-group size

The paired release trial used the same 1,000-file sample and four CPUs,
with a limit of 4,096 rows per group instead of 8,192. Dictionary settings,
compression, custody and directory synchronization used the same settings
throughout. Read accounting used the same file instrumentation as the
admission-prefix trial.

| Metric | 8,192 rows | 4,096 rows |
| --- | ---: | ---: |
| Wall time, three runs | 43.15 / 35.98 / 40.21 s | 36.14 / 36.02 / 39.66 s |
| Median time | 40.21 s | 36.14 s |
| Compressed throughput at the median | 4.84 MB/s | 5.39 MB/s |
| Decoded throughput at the median | 58.96 MB/s | 65.60 MB/s |
| Median cumulative Parquet encoding and I/O | 11.00 s | 11.02 s |
| Median cumulative file synchronization | 8.32 s | 4.06 s |
| Parquet bytes read | 711,724,238 B | 715,906,403 B |
| Original bytes read | 584,199,921 B | 584,199,921 B |

The runs overlapped and the Parquet encoding time was steady. The smaller
groups increased Parquet reads by 0.6%. Keep the existing limit while
qualifying storage changes with lower synchronization variance.

### Scan JSON frames in bounded chunks

Frame discovery scans buffered bytes in chunks capped by the existing
4 KiB cancellation interval. Quote, escape and nesting state carry across
chunks. The frame prefix is still capped at 4 MiB plus one byte. Its exact
bytes, source offset and oversize flag are passed to the existing decoder.

The paired release-mode comparison used the 1,000-file sample with four
CPUs. The final implementation ran on ext4. An earlier build with an
equivalent bounded integer conversion also ran on tmpfs to isolate the
effect of file synchronization.

| Metric | Baseline | Scan buffered frame chunks |
| --- | ---: | ---: |
| ext4 wall time, three runs | 39.94 / 44.06 / 40.50 s | 33.83 / 40.64 / 39.42 s |
| ext4 median time | 40.50 s | 39.42 s |
| ext4 median compressed throughput | 4.81 MB/s | 4.94 MB/s |
| ext4 median decoded throughput | 58.55 MB/s | 60.15 MB/s |
| ext4 cumulative decode time excluding callbacks | 19.05 s | 13.88 s |
| ext4 cumulative file synchronization | 20.30 s | 17.66 s |
| tmpfs median time | 34.19 s | 32.47 s |
| tmpfs cumulative decode time excluding callbacks | 19.31 s | 13.93 s |

Each configuration read 584,199,921 original bytes and 711,724,238 Parquet
bytes per run. The decode phase fell 27% on both filesystems. The full
ext4 times overlapped, with substantial variation in synchronization.
The four-CPU target remains at least 8.5 compressed MB/s.

A local differential check compared 20,708 synthetic inputs against the
previous framer, including truncated inputs, short reads and escapes at
buffer boundaries. The frame bytes, offsets, oversize flags and errors
were identical. The mapped pipeline suite preserved its signed output
across worker counts. The existing parser fuzz target completed 71,709
executions in 181 seconds with AddressSanitizer and no findings. No schema
or dependency changed.

### Signed report completion on 80,000 sources

Publishing from the TUI completes after both the durable receipt and the
case view refresh. In the v0.8.3 candidate, Markdown took 65.49–71.37 s
and PDF took 89.95–91.64 s across three runs. All six receipts verified.
The separate CLI report command took 11.07 s at the median.

One instrumented run measured 10.55 s for the authenticated planning
input and 15.83 s for publication and commit for Markdown. For PDF,
after the Markdown report was in the ledger, those phases took 16.70 s
and 22.29 s. Rendering itself accounted for 0.53 s and 0.22 s. The
completion path also authenticated the case separately for approvals and
for findings before refreshing the audit view.

In the trial, one authenticated case snapshot supplies the refreshed
approvals, findings and audit history. Median publication times fell
from 70.31 to 51.75 s for Markdown and from 90.44 to 71.93 s for PDF
with the same existing case and four logical CPUs. All six reports
verified. The timings still include complete authentication during both
planning and publication.

### Proposed volume-ingestion release

The first volume-ingestion release targets v0.8.8, after the engine
memory changes in v0.8.7. The derived text index is deferred. Keep the case marker 8 and export V12 for changes that preserve
published artifacts and their verification. The measured four-CPU rate is
4.94 compressed MB/s, below the 8.5 MB/s patch target.

Prioritize the extra Parquet reads and the synchronization lifecycle before
changing row-group settings again. Qualify interrupted publication and
recovery before measuring the 10,000-file realistic corpus in full. Report
compressed and decoded throughput, read amplification by phase, and the
median of three release runs at 2, 4 and 8 workers. The case 9 and V13 work
covers acquisition receipts and batching that require a custody-format change.

### Why the ordered gzip trial reads the original three times

The 6.96× result comes from the ordered 1,000-file phase harness after the
admission prefix was reused. It excludes the separate folder detector. The
194,733,307-byte compressed corpus is the denominator of every ratio here.

| Read | Bytes | Ingest phase and security purpose |
| --- | ---: | --- |
| Original 1 | 194,733,307 | `normalized_allowance` streams all gzip members and counts decoded bytes, verifies trailer CRCs, computes the acquisition SHA-256, and retains the format prefix. The decoded ceiling and disk reservation are derived before writing. |
| Original 2 | 194,733,307 | The ordered producer rewinds the verified handle, streams the gzip JSON parse and mapping, and hashes the compressed bytes it actually consumed. It compares count and digest with admission, and checks file metadata. This binds every projected record to the admitted original and detects intervening mutation. |
| Original 3 | 194,733,307 | `validate_direct_sources` calls `verify_local_source` before finishing the group. It reopens the recorded source under the authorised root without following links and verifies current SHA-256, size and recorded modification time. This also detects substitution at the original location while a producer still holds the old descriptor. |
| Parquet | 711,724,238 | Artifact and layout reads counted by descriptor, 3.655× compressed input. This instrumented run did not attribute those bytes to individual artifact verification or layout steps. |
| Subtotal | 1,295,924,159 | 6.655× for the two reported file classes. The rounded 6.96× total also includes about 59 MB of other reads, including temporary and database traffic. This trial did not measure that remainder by subtype. |

Custody requires the acquisition hash and proof that the parsed bytes match it.
The current gzip admission contract also requires CRC/decoded-byte preflight,
reservation before writes and a hash recheck. The current pipeline supplies an
independent final proof that the recorded path still resolves to those bytes.
These are separate obligations even when several share physical reads. Changing
the final path recheck, or moving expansion/CRC validation past the reservation,
needs a contract change. Replacing the final hash with mtime alone would lose
byte identity and miss a same-size modification. Folder detection is a bounded
sample outside the three passes. An out-of-order group may also discard a
speculative projection and replay it; copied originals have their own IO. The
6.96× figure describes this ordered case without copies.
