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
files with a different identity. Exact original verification uses the recorded index version and case guard.

The local result and private operational log record indexed exclusions
separately. In model responses
“rows inspected” counts every checked row, including those ruled out by an
authenticated key. The query suppresses alternative
category counts after an index exclusion because the discarded rows were not
inspected for categories.

During ingestion the case guard evaluates each distinct key in a projection
containing only its native field. The operation retains a bounded cache of
digests and decisions. Once full, it screens further keys without caching.
The prefilter can exclude a row for a different visible key even if screening
would hide another part of that record. Every candidate still goes through
normal whole-record screening before presentation.

The index has an internal version independent of the case format. A prior
index version is scanned without pruning. The index guard fingerprint includes
the case policy, screening and key evaluation sources, and the locked
versions and checksums of their dependencies. Unrelated parser, workspace,
or IRMind version changes do not invalidate the index. The build inventories
the screening sources and restricts access to application code through the
bindings associated with that inventory.
