# Storage diagnostics for large imports

[Español](../es/development/storage-diagnostics.md)

Proposed command for v0.8.4. The current CLI does not implement this command.

```text
irmind --home <DATA_DIR> doctor storage --evidence-scratch <SCRATCH_ON_EVIDENCE_VOLUME>
```

Run against the same filesystem and mount configuration as the real import.
Use an analyst-controlled scratch directory on the evidence volume, outside
the acquired evidence tree. The proposed command would create a private temporary
directory in each selected location. It would refuse unexpected file types or
an inaccessible location, use only its own synthetic bytes and clean up its
own files. The command needs no case, model or keystore access.

Measure 128 writes of 16 KiB, their file and directory `fsync` latencies,
and sequential write and reread of a 64 MiB synthetic file. Report median
and p95 sync latency, elapsed wall time and decimal MB/s for each location.
Report buffered reads as such. Cache effects and directory sync support
differ by platform. Run the same 32 MiB decoded synthetic CloudTrail payload
from memory through release gzip admission and the JSON parser. Report gzip
and JSON separately in decoded MB/s, with the compressed throughput alongside.
Bound the entire test to two minutes and report any incomplete stage.

Proposed investigation thresholds, to calibrate on supported systems. A file
sync p95 above 20 ms or a small-file write rate below 100 files/s suggests
checking metadata and sync costs. Sequential reads or writes below 50 MB/s
suggest checking the volume. A 15 compressed MB/s ingest target at a 12:1
ratio requires at least 180 decoded MB/s across the whole pipeline. If the
CPU-only combined rates cannot meet that figure, a faster disk alone will
not achieve the target. A slow storage result can have multiple causes.
The benchmark cannot attribute a delay to EDR, encryption or synchronization
by itself.

Put IRMind's data directory on a local disk outside a synchronized folder
or network share. Compare storage diagnostic runs with the same files and
settings before attributing any difference to endpoint software. An EDR
exclusion requires the organization's security approval. If approved, scope
it to the private IRMind data directory only. Keep evidence paths, exported
files and the binary under existing EDR coverage. IRMind processes untrusted
bytes from originals, so excluding the evidence tree would hide activity
around the files most likely to contain hostile content.
