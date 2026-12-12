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

Opening reports the median of three fresh processes. Remaining rows are
individual release-run measurements. Refresh with an open approval
includes the authenticated source excerpt read used by the TUI.

| Operation | Peak RSS (MiB) | Wall (s) |
| --- | ---: | ---: |
| Open, unsealed, median | 205.53 | 10.39 |
| Open, sealed, median | 229.90 | 12.09 |
| Refresh, with an open approval and its evidence source | 334.79 | 21.92 |
| Refresh after analyst denial | 235.01 | 16.04 |
| Refresh after finding confirmation | 235.08 | 13.10 |
| Seal | 137.08 | 28.94 |
| Verify export | 167.93 | 34.02 |
| Refresh, report checkpoint before ingestion | 237.11 | 10.90 |
| Verify export, report checkpoint before ingestion | 170.15 | 43.05 |
| Refresh, report checkpoint after ingestion | 1,558.11 | 46.47 |
| Seal, report checkpoint after ingestion | 1,560.16 | 65.19 |
| Verify export, report checkpoint after ingestion | 1,699.14 | 41.38 |

The release criterion is still open. Late report checkpoints retain
complete mapped history, and both local and offline verification exceed
512 MiB. The streamed path currently covers only report prefixes that
fit its bound and cases with independent mapping groups. The export
writer also still allocates the full chain (about 1.53 GiB in this
fixture). The analyst denial itself peaked at 636.78 MiB, separately
from its refresh, because the decision path can still read the full
approval history.

## Implementation and trust boundary

The normal workspace authenticates entries in bounded windows. It checks
mapping groups and constructs the approval, finding and workspace
projections against the authenticated head. The seal retains the canonical
inventory commitment and the same analyst signature. The V12 verifier
checks the same signatures, artifact bytes and signed receipts.

When mapping groups cannot be verified independently, the adapter uses the
complete catalog validator. For report and Sigma proofs the offline verifier
keeps the signed checkpoint material required to rebuild the proof and the
receipts that refer to it. Entries after the final proof checkpoint cannot
contribute to its prefix. They still participate in the verified chain.

Within a session, replacing the audit database with an earlier, correctly
signed prefix is detected against the last authenticated head. A sealed
case can detect a missing suffix against its signed seal on the first
open. For an unsealed case opened for the first time, an intact earlier
prefix cannot be distinguished from the current chain without an independent
head commitment. This change introduces no new commitment into case 8 or
export V12.
