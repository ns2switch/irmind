# Parquet Bloom filter evaluation

This release-build experiment uses the existing Rust Parquet dependency. It
runs on synthetic CloudTrail data only. The probe authenticates the
synthetic case catalog and hashes each selected Parquet before it reads
its statistics, Bloom filters or rows. It compares equal predicates and
checks the results against the ordinary scan. The measurements isolate
pruning and include per-file authentication. They exclude one-time catalog
authentication, CLI startup and response rendering.

Run the prototype with the `signed-parquet` feature using the
`signed-parquet-probe` binary. Pass `bloom`, the synthetic fixture
directory and seven days. The source fixture and its signed artifacts
are read-only. The probe creates independent scratch Parquet pairs for
the writer comparison.

## Existing entity filters

The production direct writer and compactor already emit Bloom filters
on `CommonEntities.entity_value`. The seven-day scope covered 330
signed entity artifacts and 1,135,296 candidate rows in 347 row groups
after time, row group and page pruning.

| Query | Existing pruning, median | With Bloom, median | Exact matches, both routes |
| --- | ---: | ---: | ---: |
| Absent IP | 73.38 ms | 43.11 ms | 0 |
| Present IP | 70.19 ms | 65.32 ms | 7,075 |

Bloom skipped all 347 candidate row groups for the absent IP and none
for the present one. The absent-IP timings ranged from 71.61 to 251.33 ms
for the baseline and 34.83 to 47.64 ms with Bloom. The first baseline
measurement ran with a colder filesystem cache.

## Additional event columns

The independent writer comparison used 296 event artifacts and 283,824
rows. Both sides had identical schemas and values, including test
columns for source and destination IP, account, event ID and file
hash. Source IP comes from the synthetic records. Other controlled
values make exact hits and misses repeatable. Both writers use
Snappy, 8,192-row groups and page statistics. The Bloom variant enables
six filters, counting the existing source evidence hash column, with
a target false-positive probability of 1% and 8,192 distinct values.
The benchmark alternates writer order and runs each query three times
on each of three separately constructed pairs.

| Measure | Without Bloom | With Bloom |
| --- | ---: | ---: |
| Parquet bytes | 236,293,760 | 237,006,254 |
| Parquet encoding, median | 1.103 s | 1.161 s |
| Negative source IP | 194.68 ms | 181.78 ms |
| Negative destination IP | 188.53 ms | 178.18 ms |
| Negative account | 193.81 ms | 178.76 ms |
| Negative event ID | 192.78 ms | 173.74 ms |
| Negative file hash | 216.62 ms | 191.13 ms |

The byte increase was 0.302%, the in-memory encoding cost increased
5.29%, and the baseline 296 candidate groups dropped to zero for
each negative query. The positive source IP retained all 7,075 matches.
Encoding time excludes physical writes and fsync. Query measurements
include authentication of both variants against their separately fixed
SHA-256 digests. Bloom avoids the row decode while authentication
still reads the complete file, so an eliminated row group does not
imply an eliminated file read.

## Recommendation and signing impact

Use the existing authenticated `entity_value` filters first for exact
entity predicates. Require full coverage for that entity kind and role.
Confirm candidates against the signed event row. A missing, unusable or
uncovered filter falls through to the ordinary verified scan. Substring
queries keep their existing semantics and scan path. This read-only
optimization can leave the schema, signed manifests, artifacts and
mapping identities unchanged. Production remains unchanged in this
experiment.

Emitting a Bloom filter on any existing physical column changes the
Parquet bytes and footer. For new artifacts that changes their byte
length, SHA-256, signed `ParquetArtifactV3` manifest and artifact
identity, and the seal inventory that commits to the artifact. The
manifest encoding, case 8, export V12 and the mapping identity can
remain unchanged for that writer-only change. Exact reconstruction must
still select the correct writer configuration. Previous signed files
remain intact and verifiable.

The grouped fields inside the canonical `event` JSON are not standalone
Parquet columns. A Bloom filter on the complete JSON value cannot prune a
predicate over one of its fields. Flattening those fields into new
columns would change the physical schema and the existing exact
schema validator. That needs a separate contract and approval. The
comparison used experimental columns to measure costs independently
of that decision.
