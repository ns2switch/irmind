# Large-case workspace memory qualification

The 80,000-source synthetic fixture uses disposable cases, freshly signed
with test-only keys. It retains the original synthetic Parquet bytes. The
release-only `workspace_volume` test opens a fresh process for each
operation. Measure peak resident memory for the process and elapsed wall
time. The refresh measurements call the same engine path as the TUI and
exclude terminal rendering.

For the report comparison, publish the same signed report either before
ingestion or on the completed case. The latter requires a checkpoint near
the end of the signed audit chain. The test verifies the export offline
using the synthetic analyst fingerprint.

## Results

Opening and report operations marked as median used three fresh processes
on four logical CPUs. Other rows are individual release measurements.
Refresh with an open approval includes the authenticated evidence excerpt.
The cases have 80,000 sources and independent mapping groups.

| Operation | Peak RSS (MiB) | Wall (s) |
| --- | ---: | ---: |
| Open, unsealed, median | 205.53 | 10.39 |
| Open, sealed, median | 229.90 | 12.09 |
| Refresh, with an open approval and its evidence source | 334.79 | 21.92 |
| Refresh after analyst denial | 235.01 | 16.04 |
| Refresh after finding confirmation | 235.08 | 13.10 |
| Seal | 137.08 | 28.94 |
| Verify export | 167.93 | 34.02 |
| Refresh, report checkpoint before ingestion, median | 229.66 | 14.80 |
| Verify export, report checkpoint before ingestion, median | 171.59 | 28.37 |
| Open, report checkpoint after ingestion, median | 296.08 | 17.18 |
| Refresh, report checkpoint after ingestion, median | 297.45 | 13.41 |
| Verify case, report checkpoint after ingestion, median | 166.13 | 16.82 |
| Verify export, report checkpoint after ingestion, median | 256.55 | 25.49 |
| Seal, report checkpoint after ingestion | 164.47 | 33.12 |

All table operations were below 512 MiB. The highest trial RSS among the
late-report operations was 299.57 MiB. Before streaming report checkpoints,
late refresh peaked at 1,558.11 MiB and late export verification at 1,699.14
MiB with the same signed fixtures. The table measures verification of an
existing report. Publishing a report, creating an export and taking the
approval decision itself can still use the full verifier. In this fixture
report publication and export creation reached about 1.53 GiB, and analyst
denial reached 636.78 MiB.

## Implementation and trust boundary

The normal workspace authenticates entries in bounded windows. It checks
mapping groups and constructs the approval, finding and workspace
projections against the authenticated head. The seal retains the canonical
inventory commitment and the same analyst signature. The V12 verifier
checks the same signatures, artifact bytes and signed receipts.

The report verifier replays the authenticated chain to the receipt's
checkpoint. It retains the cited proof entries and builds typed findings
and coverage projections, then checks the rendered report and each cited
Parquet row. Replay compares the hashes, signature bytes and head to the
first, fully authenticated pass before accepting the report. The same
verification runs for local operations and compatible V12 exports.
Unsupported catalogs and Sigma-dependent proofs use the complete
validator. They are outside these memory measurements.

Within a session, replacing the audit database with an earlier, correctly
signed prefix is detected against the last authenticated head. A sealed
case can detect a missing suffix against its signed seal on the first
open. For an unsealed case opened for the first time, an intact earlier
prefix cannot be distinguished from the current chain without an independent
head commitment. This change introduces no new commitment into case 8 or
export V12.

## Release qualification for case sealing

The maintainer decision for v0.8.12 adopted the paired F3 gate in
[#514](https://github.com/ns2switch/irmind/issues/514). Run 24 pairs at each of
20,000, 40,000 and 80,000 sources for a release qualification. Use eight
pairs for exploration. A repeated series is independent and uses fresh
observations. Run a separate 12-pair A/A control with the published binary
at 80,000 sources to record A/A repeatability for each qualification. Use the signed binary of
the previous published release (A) and the signed rehearsal binary for the
exact candidate (B). Alternate A/B and B/A blocks. Use the same host, test
window and fixture, with resident pages and an idle machine. Record the
binary digests and their verification, the page warmup and the individual
peak `RssAnon` and `VmRSS` readings from `/proc/<pid>/status`.

The official F3 scorer is
[`qualify_seal_memory.py`](../../.github/scripts/qualify_seal_memory.py).
Give it a JSONL file with one observation per invocation in execution order.
Each row has `sources`, `pair` (numbered from 1 at each size), `binary` (A or B),
`series` and both peak readings in integer KiB.

```sh
python3 -B .github/scripts/qualify_seal_memory.py peaks.jsonl --series default
```

For each metric and size, F3 reports the median of the paired differences
B − A and the 95% percentile bootstrap interval (10,000 resamples of whole
pairs, fixed seed). The two-sided exact sign-permutation p-value for the
paired median is informational. All six upper interval endpoints must be
at most 3% of the corresponding median for A. Record any fixed-allocator
measurements in a separate `fixed-allocator` series for diagnosis. Export and
`verify-export` retain the eight-pair time gate of at most 5% increase in
median wall time.
