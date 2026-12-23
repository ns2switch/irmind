# Workspace and report verification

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
validator.

Within a session, replacing the audit database with an earlier, correctly
signed prefix is detected against the last authenticated head. A sealed
case can detect a missing suffix against its signed seal on the first
open. For an unsealed case opened for the first time, an intact earlier
prefix cannot be distinguished from the current chain without an independent
head commitment. This change introduces no new commitment into case 8 or
export V12.
