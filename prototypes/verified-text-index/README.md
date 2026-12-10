# Authenticated text index prototype

This standalone workspace tests Tantivy 0.27.0 with a read-only `Directory`
backed by ordinary file reads. The HMAC binds the case, key epoch, generation,
schema, source-coverage digest, filenames, sizes and file hashes. The reader
checks all files before opening the index. It opens regular files without
following links and verifies each chunk again before returning bytes to
Tantivy. File handles are scoped to one read. Its locks apply to the authenticated
snapshot. The scratch writer uses `RamDirectory`.

The synthetic benchmark checks exact IPv4 tokens and up to 50 returned row
coordinates against its independent fixture. It uses disposable test key
material and a synthetic coverage digest. The sealed-case probe below exercises
the authenticated case inventory and Parquet page lookups. Production work
includes integration into the case database, incremental disk-backed segments
and measurement of the distributed executable.

```console
cargo test --release --locked --lib
cargo build --release --locked
cargo tree -e features -i lz4_flex --locked
./target/release/irmind-verified-text-index-prototype 100000
```

With two logical CPUs, three executions over 100,000 synthetic CloudTrail-like
rows produced the following results. Index size and timing can vary with
Tantivy's segment merges.

| Metric | Median | Range |
| --- | ---: | ---: |
| Build and merge in memory | 304.86 ms | 298.02–314.73 ms |
| Copy and sync the snapshot | 74.66 ms | 73.51–77.87 ms |
| Authenticate files and open reader | 7.64 ms | 7.24–7.69 ms |
| Exact lookup and check 50 fixture coordinates (first term) | 0.74 ms | 0.74–1.12 ms |
| Index size | 6.71 MB | 6.59–6.73 MB |

Peak RSS observed across the runs was 69,884 KiB. No tested term returned a
wrong coordinate. The runtime dependency tree has 122 entries including the
prototype. `cargo tree -e features` confirms `safe-encode`, `safe-decode` and
`checked-decode` on `lz4_flex`, with no `memmap2` or `zstd` dependency. The
locked prototype passed `cargo audit` against the local advisory snapshot.

## Sealed 80,000-source CloudTrail profile

The optional `signed-parquet-probe` runs independently of the IRMind executable.
Generate the synthetic 80,000-source delivery with the volume branch's large
case generator, ingest it in a fresh local-only case, verify against the input
root and seal it. The probe takes the synthetic home, case UUID and expected
public analyst fingerprint. It opens the ledger read-only, verifies app-level
signed audit entries and the seal, and uses the active artifact catalog from
IRMind. It loads a bounded byte snapshot of each touched Parquet, hashes those
bytes against its signed digest and uses page indexes for requested row
selections. Results must match the signed source, signed ordinal bound and
query. The test deliberately substitutes an invalid ordinal to exercise rejection.

```console
cargo build --release --locked --bin signed-parquet-probe --features signed-parquet
cargo build --release --locked --bin signed-parquet-probe --features index-search
```

Index construction groups the signed Parquet artifacts by their authenticated
partition day for this prototype. It authenticates each completed shard and
uses ordinary, scoped file reads. The lexical probes compare full match counts
with the offline Parquet oracle and verify up to 50 returned coordinates. A
separate verification sample spans 50 different Parquet artifacts. The probe
reports lookup and verification time and page-index availability. The fixture
requires exact IPv4 and whole-word parity. This experiment does not qualify
production ranking, additional tokenizers or integrated case policies. It
requires a fresh synthetic case with no extra report or detection receipts.

The standalone reproduction workflow builds both configurations twice in
separately staged workspaces, with the native release strip and linker settings.
The resulting size delta measures the probe. The distributed `irmind` binaries
are outside this experiment.

Both pairs matched byte for byte on all five destinations at
`f8f05b5de75e780bc793b209aef4de3bbf4f8854`. The
[workflow artifacts](https://github.com/ns2switch/irmind/actions/runs/48451351110)
record the executable checksums and sizes from each independent build.

| Target | Signed Parquet only (bytes) | With Tantivy (bytes) | Increase (bytes) |
| --- | ---: | ---: | ---: |
| Linux x86-64 | 7,606,824 | 11,879,880 | 4,273,056 |
| Linux arm64 | 6,771,056 | 10,441,456 | 3,670,400 |
| macOS Intel | 7,648,584 | 11,995,068 | 4,346,484 |
| macOS arm64 | 7,083,184 | 11,136,384 | 4,053,200 |
| Windows x86-64 | 8,276,992 | 12,705,280 | 4,428,288 |

Three independent release-mode constructions on four logical CPUs processed
3,246,240 rows from 3,390 signed event artifacts with page indexes. The signed
case held 80,000 sources and 3.159 GB of Parquet across all artifact classes.
The original synthetic gzip delivery occupied 1.504 GB.

| Metric | Median | Range |
| --- | ---: | ---: |
| Authenticate the sealed case catalog | 12.61 s | 12.52–13.24 s |
| Full reference scan (four queries in one pass) | 9.24 s | 9.20–9.31 s |
| Build and merge 80 daily shards | 42.45 s | 42.13–43.28 s |
| Copy and sync the shards | 3.80 s | 3.78–3.82 s |
| Create/authenticate manifests and open shard readers | 2.68 s | 2.68–2.69 s |
| Index size | 1.453 GB | 1.453 GB across the three constructions |

Across nine queries per term, lookup and verification took approximately 4 ms
for the first IPv4 address, 3 ms for the second and below 0.22 ms for an absent
address. The most frequent word matched all 3,246,240 rows. Its first lookup
and verification took about 0.59 s, then about 1.4 ms with the same readers.
The warm query timings exclude catalog and reader startup. The measured median
spread check was about 30 ms to verify 50 coordinates from 50 signed Parquet
files. Counts matched the full scan for all four probes and every returned
coordinate verified. An out-of-range ordinal was rejected on each construction.
The maximum RSS across the constructions was 1,610,856 KiB.

A single in-memory snapshot exceeded the original 1 GiB index-admission cap.
The first sharded attempt hit the host's descriptor limit. The current reader
uses an authenticated digest table and scoped no-follow reads so it can check
file bytes without retaining one descriptor per index member. The local
prototype test confirms that changed bytes are rejected even after opening.
