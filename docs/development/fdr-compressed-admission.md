# Compressed FDR admission

Implemented in the FDR ingestion pipeline. [Español](../es/development/fdr-compressed-admission.md).

## Admission and reservation

`DecodedJson16` was introduced for `parser-fdr/fdr-source-v1`. Starting in
v0.7.2, `parser-json/json-source-v1` also uses it for gzip. VPC Flow Logs use
`CompactFlow32`. Other decoders require separate approval to use this profile.

The first pass opens the original for reading, caps physical and decoded
input at 50 GiB, and validates the CRC and size trailer of every gzip member.
It counts through a reusable 16 KiB buffer with bounded decompressor state.
It does not materialize or spool decoded bytes. For plain JSONL, the original
file length supplies the count without a full extra read.

The count sets the normalized ceiling (`decoded_bytes × 16 + 64 MiB`). The
coordinator then checks available case disk space against the complete group
reservation, including scratch and safety margin, before any normalization.
If disk space is insufficient, the error shows the required and available
bytes. The ceiling does not reserve any physical space by itself.

During normalization, the reader takes at most the admitted bytes plus one
byte to detect expansion. Crossing that ceiling aborts the source. The
original-byte hash check still runs independently before publication of a
successful ingestion. Case-local staging, rollback and order checks continue
to apply.

## Verification

A regression test appends a valid gzip member to the open original after
preflight and requires both the decoder and the parallel ingestion path to
stop at the earlier decoded ceiling. The integration test also checks spool cleanup.
Another test counts 64 MiB across two members using the fixed buffer, then
checks that a truncated final trailer fails. The integration test verifies
reconstruction, sealing and export against the compressed original and
rejects a later modification on reconstruction.

```sh
cargo test -p irmind --release --test identity_ingest one_gib_release_fdr_gzip_and_jsonl -- --ignored --nocapture
```
