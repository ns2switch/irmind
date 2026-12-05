# EVTX ingestion receipt

Status: approved by the analyst on 2026-12-04; implemented in the EVTX ingestion fix.

The current case can already sign the identity of the complete original and
the number of rejected records in a mapped source. `SourceRecordSetV1` requires
at least one row. The existing rejected samples are for record rejections.
A valid empty EVTX and a dirty file with intact records need an explicit
receipt. The proposal keeps the existing case marker 8, V12 export header
and section counts, and uses the existing signed audit envelope.

## Payload and binding

Audit kind: `evtx-ingest-summary-v1`. Its payload uses the same
lowercase hexadecimal encoding as source manifests. The decoded payload is
the following fields in order. Integers are unsigned and big-endian.

| Field | Encoding |
|---|---|
| Body identifier | ASCII `irmind-evtx-ingest-summary-v1` followed by NUL |
| Source-manifest identity | 32 bytes, the existing `SourceRecordSetV1.manifest_identity` digest of `SourceManifestV2` |
| Observed file flags | u32, the flags read from the EVTX file header |
| File-header CRC valid | u8, 0 or 1 |
| Valid chunks | u32, full chunks with verified header and data CRCs and readable BinXML framing |
| Unallocated chunks | u32, all-zero full chunks |
| Rejected chunks | u32, full chunks excluded for invalid structure, CRC or parser initialization |
| Truncated final chunk | u8, 0 or 1 |
| Retained records | u64 |
| Observed rejected records | u64 |

Load the matching `SourceManifestV2` by its existing identity. Its parser
must be `parser-evtx` with the admitted version. Require a unique receipt
per manifest and equality between observed rejected records and
`SourceManifestV2.rejected_records`. The two record counts must add to at
most 8,000,000. For at least one retained record, require the authenticated
`SourceRecordSetV1` for the same manifest and exact count. For zero retained
records, the manifest and receipt account for the original. This acquisition
does not create an empty mapping run or a fabricated Parquet row.

Check the manifest's byte size against the 4,096-byte header, 4 GiB source
limit and 65,536-byte chunk size. The sum of valid, unallocated and rejected
chunks must equal the number of complete physical slots after the header.
The truncation bit must match the presence of remaining bytes. Use checked
arithmetic. A clean file with an invalid header CRC or a corrupt full chunk
and no evidence of a partial tail still fails ingestion under the current
clean-file rule. If no valid chunk remains, require at least one all-zero
chunk, a valid file-header CRC and zero rejected or truncated chunks.
The decoder also checks that the original header declared no records.
Every nonzero record count requires at least one valid chunk.

The helper validates the structural header before scanning and checks the
CRC of every usable chunk, including a chunk with the no-CRC flag set. An
empty file with preallocated zero space requires a trustworthy header that
declares no records. With a valid chunk but zero retained records, observed
record rejections and unavailable chunks distinguish incomplete recovery
from an empty source. The number of records in unavailable chunks is
unknown. Do not infer it from untrusted header fields.

Write the receipt in the same case audit transaction as the manifest and,
when present, the mapping lineage. Copy and hashing policy stays with that
manifest. For an empty source, `/verify <root>` checks the original by size
and SHA-256. Export transports the signed receipt in the existing audit
stream. A third party verifies its signature, manifest binding and counts
against the signed lineage. Verifying the decoder's recovery against original
bytes requires those bytes and the original decoder. Earlier binaries that
cannot authenticate this kind reject a case or export that uses it.

## Analyst presentation

Show dirty, header CRC, accepted records and observed record rejections.
Show the four chunk counts separately. Unavailable chunks mean that the
evidence may have gaps. Present an intact zero-event log as an accepted
source with zero events. Keep the current distinction between the rejected
source-attempt counter and signed outcomes of folder imports.

## Review vectors

Generate the [vectors](evtx-ingest-summary-vectors.json) using
`python3 scripts/generate_evtx_summary_vectors.py`.
The fixed manifest digests are synthetic placeholders for this payload
encoding. The companion context identifies the expected size and lineage
count. Verify the SHA-256 with any independent implementation. Integration
tests must replace the placeholders with manifests from signed cases and
exercise seal, reconstruction and V12 verification.
