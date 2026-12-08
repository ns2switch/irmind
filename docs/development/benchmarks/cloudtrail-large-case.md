# Large CloudTrail cases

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
