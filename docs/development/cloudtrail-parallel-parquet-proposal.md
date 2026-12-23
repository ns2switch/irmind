# Parallel CloudTrail Parquet writing

**Approved for v0.8.9.**

## Options

| Option | Ordering and throughput | Disk and memory |
| --- | --- | --- |
| Independent writers per partition, bounded by one shared worker budget | Assign partitions, source order, segment boundaries and artifact names before scheduling independent encoding work. Validate and publish results in the canonical sequence even if workers finish out of order. A single hot partition requires splitting at deterministic segment boundaries. | Share the current 128 MiB writer memory envelope across lanes. Write final segments directly under the existing capture and output reservation. |
| Parallel sorted runs by source group with a deterministic merge | Gives work to several cores even for a skewed partition. A merge still has a serial ordered boundary. Repeated Arrow and Parquet construction adds serial work. A row-group copy design must separately verify dictionaries, offsets, statistics and footer construction. | If encoded temporary runs total S bytes, writing and reading them adds at least 2S bytes of I/O. If runs live until final files are durable, reserve at least S plus final output at the overlap. Measure with incompressible and high-expansion events. |

Prefer partition and segment writers with a single ordered custody commit.
Assign deterministic source and row boundaries. Decompress each verified
private capture once, checking SHA-256 and CRC. Share the memory and disk
envelope. Only the coordinator advances custody after checking every
source and artifact of the group. Cancellation discards uncommitted parts.
Resume recovers complete signed groups. The first experiment also times
Arrow table construction and row-group encoding separately so the
remaining serial work is visible.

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
