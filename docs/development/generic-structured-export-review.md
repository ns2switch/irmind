# Generic structured decoder and export bindings

[Español](../es/development/generic-structured-export-review.md)

Final review of the proposed decoder identity and export bindings for v0.9.
The approved admission rules and their original vectors remain in the
[generic structured contract](generic-structured-contract.md).

The decoder identity is `parser-structured-generic` /
`generic-structured-source-v1`. The clean source formats are `generic-json`
/ `generic-json-v1`, `generic-jsonl` / `generic-jsonl-v1` and `generic-csv`
/ `generic-csv-v1`. Selection is local fallback after the existing catalogue.
The fallback confidence is 15. Implicit envelope paths and ambiguous timestamp
inference remain unsupported. Any future decoding semantics that change
canonical records require a different decoder version.

## Authenticated links

- `SourceManifestV2` ties exact bytes, acquisition reference and selected
  parser to the original. `SourceRecordSetV1` binds its digest and the same
  source and decoder to the ordered canonical records.
- An ordinal is a source slot, not the position in the retained-row list.
  The typed access path must use the authenticated set's checked logical
  span (accepted plus rejected slots), then resolve the exact tuple. A slot
  that was rejected is unavailable, even when it is below the bound. Count
  every framed in-data slot excluded during decoding as a rejected slot in
  this profile, with a reason visible to the analyst. A CSV header is sheet
  metadata. If the eventual policy requires an independently counted omitted
  slot, an additional signed span proof requires separate approval.
- Original byte offsets are optional and literal. Cite the same source hash
  and ordinal through `raw_records`, search and exports. For plain JSONL the
  offset is the start of the corresponding physical line. A query cannot
  substitute a value from another record with the same timestamp or field.
- `MappingRunV1` records all generic rows as unclassified, with no claimed
  mapping identity. The existing derived artifact links bind the profile,
  exact record set and file bytes. Category and outcome remain unknown.
  Display inferred hints from authenticated values without assigning them entity
  roles or adding them to the confirmed graph.

## Export vectors

The new decoder uses existing source and record commitments within case 9 and
V13. No new export section is required for this decoder. The synthetic review
vector provides a source manifest, the original-source export frame and the
record-set frame bodies. It intentionally retains ordinals 0 and 2, with a
rejected duplicate-key row at ordinal 1. The source record tuples and original
offsets are reproducible. The wire vector covers source linkage. A complete
signed case with the actual writer's derived Parquet will be an implementation
acceptance vector after the decoder identity is approved.

[Export binding vectors](generic-structured-export-vectors.json)
· [Independent Python generator](generate-generic-structured-export-vectors.py)
