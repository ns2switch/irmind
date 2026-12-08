# Storage diagnostics for large imports

[Español](../es/development/storage-diagnostics.md)

The storage diagnostic measures IRMind's data volume and an analyst-controlled
scratch directory on the evidence volume. Use a release build for measurements.

Run against the same filesystem and mount configuration as the real import.
Use an analyst-controlled scratch directory on the evidence volume, outside
the acquired evidence tree. Both directories must already exist.

```sh
irmind --home <data-directory> doctor storage --evidence-scratch <scratch-directory>
```

IRMind uses private temporary directories, writes only synthetic bytes and
removes its own files. It needs no case, model or keystore access.

The command reports median and p95 file and directory `fsync` latency for
128 writes of 16 KiB. It also measures sequential write and buffered reread
of a 64 MiB synthetic file in decimal MB/s. Windows reports file sync only.
Caching, compression and deduplication can affect the measurements. The CPU
test measures gzip admission with CRC and JSON decoding separately from memory
using the same 32 MiB synthetic CloudTrail input. The two-minute budget and
Ctrl+C are checked between operations. An operating system call blocked on
storage must return before the diagnostic can stop.

Investigation thresholds are starting points for supported systems. A file
sync p95 above 20 ms or a small-file write rate below 100 files/s suggests
checking metadata and sync costs. Sequential reads or writes below 50 MB/s
suggest checking the volume. A 15 compressed MB/s ingest target at a 12:1
ratio requires at least 180 decoded MB/s across the whole pipeline. The CPU
probe uses one worker. Below 45 decoded MB/s for gzip and JSON combined,
even ideal four-worker scaling on the same host falls short before mapping
and writing. A slow storage result can have multiple causes.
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
