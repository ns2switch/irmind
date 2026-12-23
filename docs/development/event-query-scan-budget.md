# Structured event query scan budget

[Español](../es/development/event-query-scan-budget.md)

The local scan still has a two-second work budget. `time_limit` means the request
stopped before it could establish coverage. The tool description directs the
model to narrow the time range, source or predicates and repeat the query.

Keep the two-second default. Wide or sparse queries can remain partial. Use authenticated source and predicate pruning before considering a new deadline.

## Verified pruning follow-up

The scanner first selects partitions and source/decoder bindings from the signed
catalog. It then verifies the Parquet digest before reading footer statistics.
Exact group time bounds include the full sub-microsecond interval. Missing,
inexact or nullable bounds remain eligible. After observing an additional
matching row beyond the requested limit, the scanner can exclude strictly
later groups for oldest-first results and strictly earlier groups for
newest-first results. Ties still compete by source hash and ordinal.

A longer deadline alone cannot establish completeness while the byte or row budget is active.

## Authenticated page reads

The scanner checks the whole artifact digest before reading page statistics or
offsets. It keeps null timestamps and both boundary microseconds for the exact
row check. For a wide group, it can read time coordinates and divide selected
rows at the projected column's page boundaries. The byte accounting includes
compressed pages, decoded pages and dictionaries. Each read remains bounded
by 3 MiB and the scan retains its 128 MiB and 100,000-row ceilings. When safe
page selection is unavailable, the original bounded group read or partial
result applies.

Keep the shipping bounds. Exclude rows by authenticated predicates before loading full presentation columns.

## Classification before presentation

On artifacts that carry authenticated page indexes, the scanner can check
category, event type and outcome from bounded classification pages before
loading the text column. Source-field predicates still require the authenticated
record and its screened presentation. This preserves partial coverage when
ContentGuard makes a requested value unavailable.

The scan and byte bounds remain in force.
