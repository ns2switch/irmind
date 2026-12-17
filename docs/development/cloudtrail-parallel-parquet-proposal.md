# Parallel CloudTrail Parquet writing

**Approved for v0.8.9.**

## Measured baseline

The v0.8.8 candidate ingested the synthetic 10,000-source profile with
1,935,022,600 compressed and 23,556,572,600 decoded bytes. The median of
three four-CPU runs was 395.93 s, 4.89 compressed MB/s and 2.02 occupied
cores. The median-duration run used 768.86 CPU seconds. Mapping and decode
used a median 506.73 CPU seconds including callbacks. The ordered writer
used 228.65 CPU seconds for replay and Parquet and spent 104.19 s waiting
for the next source in signed order. Across workers, completed producers
waited a cumulative 934.89 s. The disk quota mutex accounted for 0.33
cumulative seconds of wait. Phase timers overlap.

With the current total CPU work, perfect distribution gives CPU-only
lower bounds of 384.43, 192.21 and 96.11 seconds on 2, 4 and 8 CPUs. Those
are throughput ceilings of 5.03, 10.07 and 20.13 MB/s, before serial work
or I/O. At 1,935 MB, 8.5 MB/s allows 227.65 s. Using 3.5 cores with the
same CPU work would require 219.67 s. The present single writer's CPU
alone is close to the entire wall-time budget.

An idealized split of the same CPU work leaves room for at most 36.6 CPU
seconds of serial work to average more than 3.5 occupied cores on four.
A speedup of 1.7× from four cores to eight allows at most 39.1 seconds
under the same simple model, ignoring storage waits. Profile the ordered
coordinator separately. If it rebuilds every row group, it misses both
budgets on the current workload.

The source pathname tuple (UTC day, account and region) yields 40 input
partitions in this corpus, each with 200–300 sources. The largest tuple
holds 64.92 MB compressed, or 3.35% of the total. The largest four hold
13.33%. Offline assignment by compressed size places the largest of 2,
4 and 8 lane loads at 1.00002, 1.00016 and 1.01464 times the ideal load.
That is an input-weight proxy. The runtime allocator, row expansion,
mapping routes and skew in other cases still need measurement.

A full census parsed the 23.56 GB decoded from all 10,000 synthetic files.
The 12,144,213 rows formed 40 account/region/UTC-day partitions with no
cross-partition files and no differences from the path-based preview in
this corpus. With a fixed 128-path window, 41 of the 79 windows contain a
single partition and 38 contain two. Greedy assignment by observed rows
had maximum lane loads of 1.00013×, 1.00060× and 1.02243× the ideal at 2,
4 and 8 lanes, respectively. These are counts of the input rows, before
artifact projection. A writer that parallelizes only the partitions of
one current window therefore gives at most two partition jobs to the
encoders on this profile. Qualify multiple consecutive groups in flight
with ordered publication, or deterministic subdivisions of a hot
partition, before forecasting an end-to-end speedup. Production routing
must use authenticated record data because files can cross partitions.

## Independent staging probe

A release-only probe used the 1,000-file sample (194.73 MB compressed),
eight consecutive groups and separate staging slots. It compared all
192 physical manifests exactly after ordering by group. It included
acquisition, decoding, mapping and Parquet writing. It did not publish
the groups or advance signed custody.

| CPUs | Concurrent groups | Compressed MB/s |
| ---: | ---: | ---: |
| 2 | 1 | 4.11 |
| 2 | 2 | 5.02 |
| 4 | 1 | 6.20 |
| 4 | 2 | 8.49 |
| 4 | 4 | 8.64 |
| 8 | 1 | 6.08 |
| 8 | 4 | 13.26 |
| 8 | 8 | 14.25 |

The first eight-group run failed with a 1,024-descriptor process limit,
with 1,009 descriptors observed at a 100 ms sample interval. The same
probe with a temporary 4,096 limit used up to 1,159 and completed.
After closing gzip captures without copy mode and reopening by recorded
identity, the eight-group run used 163 at the normal 1,024 limit. The
decoder still checks the capture SHA-256 and gzip CRC. Copy mode retained
its writable handle for durable publication. Windows retained that handle
because the last-write timestamp can change when the writing handle closes.
[Microsoft File Times](https://learn.microsoft.com/en-us/windows/win32/sysinfo/file-times)

The full 10,000-file synthetic corpus produced 1,363 identical physical
manifests across one, two and four concurrent groups on four CPUs.
Staging took 376.71 s, 249.53 s and 208.54 s, or 5.14, 7.76 and
9.28 compressed MB/s respectively. At 8.5 MB/s, the end-to-end time
allowance is 227.65 s. The last staging run leaves about 19 s for work
outside the probe.

A separate release-build run pinned each staging process to the measured
CPU count and accounted for all of its threads. Four CPUs had a three-run
median of 10.39 MB/s (9.78–10.53) and 3.69 occupied cores (3.66–3.73).
Single runs on two and eight CPUs reached 5.71 and 18.04 MB/s, with
1.93 and 7.07 occupied cores. All five runs produced the same digest of
the 1,363 physical manifests. Observed peak RSS was at most 352 MiB for
the four-CPU run and 629 MiB for the eight-CPU run.

## Signed publication probe

The next probe used the normal signed publication path and a shared disk
reservation. A test-only preparer stages four consecutive groups at once.
Before publishing, it checks each group's partition allocation against the
canonical sequence of preceding manifests. The signed coordinator still
commits in source order. The timing includes acquisition, decode, mapping,
Parquet, final artifact verification and signing. The subsequent full engine
verification is outside that timing.

| Mode on 4 CPUs | Runs | Seconds | Compressed MB/s | Occupied cores | Peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| Sequential groups | 1 | 353.82 | 5.47 | 2.00 | 262 MiB |
| Four prepared groups, median | 3 | 202.34 | 9.56 | 3.42 | 354 MiB |
| Four prepared groups, range | 3 | 201.30–214.33 | 9.03–9.61 | 3.41–3.43 | 351–357 MiB |

Each full run decoded 10,000 private gzip captures once. All four runs
verified 21,523 signed entries and the same 1,363 Parquet artifacts. The
sorted canonical signed manifests have the same digest in all four runs
(`8590570ec4e8a9f02cd268197549e05e25b5b557db79f73e0547dc5a624a21be`).
The prototype exceeds the 8.5 MB/s goal on this corpus. Mean CPU occupation
remains below 3.5 cores.

The preparer waits for the entire four-group window before publishing.
An ordered queue should publish the next group once it is ready while
keeping other lanes occupied. The canonical allocator must assign scopes
from verified records before encoding so that crossing a cardinality cap
does not invalidate a valid source or cause an extra decode. The production
path still needs shared memory and descriptor limits, and coverage for
copied originals, duplicate inputs, interruption and requeue. A unit
regression exercises an earlier group consuming the final allocation slot.

## Options

| Option | Ordering and throughput | Disk and memory |
| --- | --- | --- |
| Independent writers per partition, bounded by one shared worker budget | Assign partitions, source order, segment boundaries and artifact names before scheduling independent encoding work. Validate and publish results in the canonical sequence even if workers finish out of order. Forty balanced input partitions support eight lanes on this profile. A single hot partition requires splitting at deterministic segment boundaries. | Share the current 128 MiB writer memory envelope across lanes. Write final segments directly under the existing capture and output reservation. |
| Parallel sorted runs by source group with a deterministic merge | Gives work to several cores even for a skewed partition. A merge still has a serial ordered boundary. If the merge repeats Arrow/Parquet construction it can reproduce the current ~229 CPU second bottleneck. A row-group copy design must separately verify dictionaries, offsets, statistics and footer construction. | If encoded temporary runs total S bytes, writing and reading them adds at least 2S bytes of I/O. If runs live until final files are durable, reserve at least S plus final output at the overlap. Measure with incompressible and high-expansion events. |

Prefer partition and segment writers with a single ordered custody commit.
Assign deterministic source and row boundaries. Decompress each verified
private capture once, checking SHA-256 and CRC. Share the memory and disk
envelope. Only the coordinator advances custody after checking every
source and artifact of the group. Cancellation discards uncommitted parts.
Resume recovers complete signed groups. The first experiment also times
Arrow table construction and row-group encoding separately so the
remaining serial work is visible.

A release run on the deterministic 1,000-file sample measured 194.73 MB
compressed, 629.62 MB across 171 Parquet files at peak, and 802.85 MB
of total logical bytes in the case directory at peak. These are sampled
high-water marks from a 200 ms poll, not storage reservations. If temporary
runs approach the measured Parquet footprint, the merge would move about
1.26 GB of extra I/O for that sample. Scaling by compressed volume gives
roughly 6.26 GB of runs and 12.51 GB of additional I/O at 10,000 files.
Measure those figures directly if the merge design advances. Different
ordering and encoding may change the compression ratio.

Qualification uses the full 10,000-file release profile and a
single-partition stress profile. Run three trials each at 2, 4 and 8 CPUs,
with native and delayed sync. Measure CPU utilization, compressed and
decoded throughput, lane imbalance, memory/disk peaks and ordered commit
waits. Target more than 3.5 occupied cores at four, 8.5 MB/s compressed,
and at least 1.7× throughput from four to eight. Verify identical source
and row coordinates, record content, artifact order and digests across
worker limits and scheduling, plus interrupted ingestion and V12
verification on the five release targets.

The proposal keeps case 8, V12 and the signed manifest encoding. If
deterministic segment boundaries or writer settings change the written
Parquet bytes, the corresponding artifact hashes, manifests and seal
inventory change. Measure the exact diff and obtain approval before
choosing such an output plan. Earlier artifacts remain verified against
their own signed bytes.


## Production writer qualification

For local gzip JSON ingestion without copied originals, the writer can stage
up to eight consecutive groups within the configured worker limit and shared
capture reservation. It derives tentative routes from authenticated records
and checks them against the inventory in source order. If an earlier group
consumes a partition slot, the coordinator encodes the affected group again
from its verified private captures. Publication uses the existing signed
transaction for each group. The regression test compares every Parquet byte
when a preceding group consumes the last account partition slot.

Three release runs per worker limit used the same 10,000 synthetic files on
Linux with ext4 and the specified CPU affinity. The corpus contained 1.94 GB
compressed and 23.56 GB decoded. The timer covered acquisition, decode,
mapping, Parquet writing and signed publication.

| Workers | Seconds, median (range) | Compressed MB/s, median |
| ---: | ---: | ---: |
| 2 | 426.30 (375.70–443.28) | 4.54 |
| 4 | 230.39 (200.40–248.19) | 8.40 |
| 8 | 139.01 (115.68–152.80) | 13.92 |

The first four-worker series overlapped other local work. The exact
candidate was then run three more times with four CPUs and with the other
disk benchmarks suspended. That series took 203.06 s median
(202.72–220.15), or
9.53 compressed MB/s. The release notes use
this measurement.

The 1,363 manifests matched in all twelve ext4 runs. SHA-256 of their ordered,
length-prefixed canonical encodings was `8590570ec4e8a9f02cd268197549e05e25b5b557db79f73e0547dc5a624a21be`.
The full-profile parity runs additionally verified each on-disk artifact
against its signed manifest after ingest at each worker limit. The released
case and export formats stay at case 8 and V12.
