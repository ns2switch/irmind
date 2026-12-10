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

## Full executable and fresh-process startup

The isolated `prototype/v087-distribution` branch links the probe into the full
IRMind v0.8.4 executable behind `prototype-distribution-index`. The actual
release settings run on the five native CI targets. On the local x86-64 build,
with the same release profile and stripping for both executables and without
runner ThinLTO or mold, the feature increased the executable from 60,051,880
bytes to 64,070,568 bytes (+4,018,688 bytes). The probe reads pre-existing signed
Parquet through an experimental command.

| Native release target | Baseline bytes | With Tantivy | Added bytes |
| --- | ---: | ---: | ---: |
| Linux x86-64 | 53,013,576 | 56,539,976 | 3,526,400 |
| Linux ARM64 | 44,994,928 | 47,944,432 | 2,949,504 |
| macOS Intel | 52,311,088 | 55,929,044 | 3,617,956 |
| macOS Apple Silicon | 47,524,560 | 50,848,640 | 3,324,080 |
| Windows x86-64 | 53,460,480 | 57,156,608 | 3,696,128 |

Each runner built one release-profile executable per configuration and recorded
its size and SHA-256. The stand-alone probe has a separate bit-for-bit
reproducibility check. The full linked executable still needs that check on all
five targets before distribution. The Linux x86-64 retry changed the measurement
script's use of the Python standard library. The Rust inputs match the original
run. [Four native targets](https://github.com/ns2switch/irmind/actions/runs/48460729456).
[Linux x86-64](https://github.com/ns2switch/irmind/actions/runs/48462737484).

This restart experiment builds the cache once and reopens it three times in
fresh processes, with the host's ordinary filesystem cache. Each process
validates the signed catalog, checks the authenticated shard manifests, opens
the on-disk index and verifies 50 matching rows. The benchmark uses a public
fixture key. A production integration requires the dedicated keystore key from
the contract.

| Metric | Median | Range |
| --- | ---: | ---: |
| Authenticate the signed catalog | 12.62 s | 12.33–13.06 s |
| Reopen and authenticate 80 index shards | 1.60 s | 1.57–1.62 s |
| Reopen index and return first verified result, catalog already authenticated | 1.64 s | 1.61–1.66 s |
| Fresh process to first verified result | 14.41 s | 14.09–14.81 s |
| Warm exact-IP query in the full executable | 3.48 ms | 3.27–3.58 ms |

Peak RSS on restart was 1,211,564 KiB. Initialized readers comfortably meet the
one-second query goal for the exact-IP probe. Opening all shard readers on the
first query misses it even with an authenticated catalog. For production,
measure lazy opening of the authenticated shards in the selected time window,
and keep the Parquet fallback until the index can establish full coverage.

### Background authentication for a case session

The `session-cache` probe starts catalog authentication in a background
worker. The Parquet fallback and the index share the resulting authenticated
catalog. During warm-up the probe reports the Parquet route explicitly. The
fallback waits for that same catalog and queries the requested day. The index
opens only after authenticating the bytes of its shards, and every displayed
coordinate is checked against signed Parquet. This trial uses an immutable
sealed synthetic case.

| Metric on 80,000 sources | Median | Range over three processes |
| --- | ---: | ---: |
| Dispatch the background worker | 0.056 ms | 0.055–0.061 ms |
| Authenticate the catalog once | 13.41 s | 13.41–13.44 s |
| Parquet check for one day after that catalog is ready | 95.58 ms | 93.84–96.02 ms |
| Catalog and all shards ready | 15.18 s | 15.15–15.19 s |
| First exact IP query using the ready session | 33.73 ms | 33.51–34.27 ms |
| Second exact IP query | 2.86 ms | 2.82–2.91 ms |
| Negative exact IP query | 0.103 ms | 0.090–0.114 ms |
| Term present in all rows | 739.43 ms | 737.67–740.94 ms |

The fallback and indexed routes agreed on 1,010 matches in the first day.
Peak RSS reached 1,863,824 KiB with all shards loaded. The session gate should
be keyed to the authenticated case head, operation head and active layout.
When any of these changes, invalidate the cached coverage, and serve Parquet
until the replacement is authenticated. The current benchmark uses the full
Linux x86-64 executable in the local release profile. Two clean native builds
with the distribution settings produced the same size and SHA-256 for the
full executable at `b8ead38f` on all five targets. [Reproducibility run](https://github.com/ns2switch/irmind/actions/runs/48492019973).

| Target | Bytes | SHA-256 |
| --- | ---: | --- |
| Linux x86-64 | 56,631,496 | `36ba55c8e5af519d5c06d15a40f6012b747084b049660f5ba587a521aaba0465` |
| Linux ARM64 | 48,075,504 | `ff2686d9ba82d6f4cc7d801ebf07b542aee69ebf4fc387a8bf2fc22ac534a5de` |
| macOS Intel | 56,053,036 | `e39832468ccbd86d06a80a5f4034992002c74b321ed8508836cae71ae379f386` |
| macOS Apple Silicon | 50,948,912 | `904be57380d33eb01df7c97b309ae8c7e18ba8886d386f90afbaaddf5ce49d95` |
| Windows x86-64 | 57,275,392 | `334779ad843e5675c5fedfb1405b68a1c7f2d9dc7692b0c44aaf7d9b31155f3c` |

### Memory during a case session

On the same sealed 80,000-source fixture, the prototype validates the entire
catalog and retains only the authenticated physical event coordinates and
per-source ordinal bounds. It verifies all index shard manifests at warm-up.
A query opens readers in turn. The default retains zero readers between
queries. A probe setting, \`IRMIND_PROTOTYPE_RETAINED_READERS\`, selects a higher
resident count. Readers retain at most two decoded document blocks each.

| Retained readers | Peak RSS, median (range) | First exact IP, median | Negative exact IP, median | Common term, median |
| --- | ---: | ---: | ---: | ---: |
| 0 | 500.0 MiB (499.8–500.1) | 120.5 ms | 115.7 ms | 845.5 ms |
| 4 | 541.3 MiB (541.2–541.5) | 117.9 ms | 110.5 ms | 837.3 ms |

These are three Linux release runs per setting. The default bounds individual
verified directory reads to 64 MiB. The probe setting
\`IRMIND_PROTOTYPE_INDEX_READ_BYTES\` can lower that limit. A denied read or
an unavailable index routes the probe to authenticated Parquet. The read
limit bounds a buffer allocation; catalog, decompression and other runtime
allocations also contribute to process RSS.

Engine qualification still requires the case session to own the cache and its
invalidation, a memory envelope for the full execution path, and the five
native reproducibility checks on the final executable.

The same probe linked into the full release-profile Linux executable reached
519,468 KiB median peak RSS (519,104–519,480 KiB) with zero retained readers.
The first exact IP query took 122.9 ms median and the common-term query took
812.8 ms median after warm-up. Setting a one-byte read allowance forced the
Parquet route, which returned the same 1,010 first-day matches.

The session probe also accepts `IRMIND_PROTOTYPE_INDEX_SESSION_BYTES`. Its
ceiling is 256 MiB for Tantivy directory allocations across active readers.
Each reader reserves up to 128 MiB from that pool. It charges the requested
buffer, a possible atomic-read copy and the authentication scratch block
before allocating. Charges stay with the reader even if an individual buffer
is released. The next reader can reuse the allowance after the last handle
drops. A denied reservation or read routes the query to authenticated Parquet.
This ceiling covers the directory, with catalog, query and codec allocations
still part of the end-to-end memory measurement.

On the 80,000-source fixture, three Linux release runs pinned to four logical
CPUs used 500.1 MiB median peak RSS (500.0–500.3 MiB). Verified queries took
113–865 ms across the three runs. With a one-byte session limit the fallback
returned the same 1,010 first-day matches. These measurements use the
standalone probe. The case engine, the linked release executable and the
five-target reproducibility check still require qualification for this change.

The full Linux executable linked with `prototype-distribution-index`,
ThinLTO and one codegen unit reached 506.6 MiB median peak RSS in three runs
(506.4–506.6 MiB). Verified queries took 113–830 ms after catalog warmup.
The median warmup was 13.96 s and startup with `--version` took 2.84 ms.
This test uses the executable's experimental probe entry point.

The linked Linux session acceptance now includes an exact-IP query with zero
matches in seven consecutive signed day partitions. The cache must authenticate
the expected coverage for each partition before answering. The authenticated
Parquet scan of the same seven partitions is the reference. A one-byte index
session budget exercises the fallback without relying on an empty index result.

In three fresh processes on the 80,000-source fixture, the nine warm indexed
measurements had a 9.92 ms median (9.70–14.45 ms). The whole-window Parquet
reference took 962 ms median (955–2,258 ms). Both found zero matches. The
one-byte budget also completed the Parquet negative control in 959 ms. A
separate copy with the seventh shard absent fell back to Parquet and confirmed
the same zero matches. Peak
process RSS was at most 519,784 KiB (507.6 MiB). These measurements exercise
the linked synthetic acceptance probe. The engine's case-session lifecycle
still needs separate qualification.

## Engine case session

The experimental executable opens a synthetic sealed case with the real
`Engine::open_case_session` and `Engine::open_case_workspace` routes. The
verification-only port accepts a pinned public fingerprint. An authenticated
head starts one background index generation. Concurrent leases share that
generation. A new head or closure of the final lease cancels it. A worker
that completes late cannot republish a closed or superseded generation.
Readers use one shared process allowance of 256 MiB.

Three fresh processes on the 80,000-source fixture measured a median engine
open of 9.82 s with the index adapter and 9.80 s with the engine alone. The
index became ready at 23.55 s from process start (23.50–43.12 s). The
seven-day negative query took a median of 10.10 ms (9.55–11.38 ms), after
checking agreement with Parquet. A separate positive query took 5.29 ms
including verification of 50 out of 1,010 matching coordinates. Each indexed
process released its search generation when the case lease closed.

Full-process peak RSS was 1.95 GiB at the median with the adapter
(1.83–1.95 GiB) and 1.53 GiB with the engine alone. The reader allowance does
not include allocations for the authenticated case workspace or the catalog.
The fixture has 172,220 signed entries whose payloads total 565,453,440 bytes
(539.26 MiB), including 309,981,916 bytes of Parquet artifact metadata. The
ordinary engine currently loads all entries into memory. Meeting the 512 MiB
goal requires streaming the same verification checks and reusing that
authenticated catalog for the index. The experimental
command exercises the lease. Production query dispatch and five-target
qualification of this integration remain pending.
