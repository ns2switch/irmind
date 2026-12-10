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
material and a synthetic coverage digest. Production work still includes
binding segments to the authenticated case inventory, Parquet page lookups,
serialization to the case database, constructing and resuming disk-backed
segments, and measuring sizes and reproducibility on the five release targets.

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
