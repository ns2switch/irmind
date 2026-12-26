# Native keys in authenticated Parquet

The index contains bounded keys for exact native predicates. The Parquet hash
covers the columns and the identity of the evidence screening policy. The
reader verifies that hash before loading the index. A missing index, an unknown
value or a different screening identity leaves a row eligible for the original
scan. Text search keeps its existing free-text matching rules and uses the
smaller text pages without testing native keys.

A key can exclude a row only when it remains unchanged after screening and is
different from the requested value. An unrelated redacted field does not stop
that comparison. Final matches still use the original record and the usual
presentation policy. A protected key itself cannot exclude a row. Compaction
keeps the first screening identity and disables pruning on rows taken from
files with a different identity. Reconstruct with the binary and case guard
that produced the index when exact original verification is needed.

Indexed exclusions have their own counter. The query suppresses alternative
category counts after an index exclusion because the discarded rows were not
inspected for categories.
