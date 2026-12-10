# Structured event query scan budget

[Español](../es/development/event-query-scan-budget.md)

The local scan still has a two-second work budget. `time_limit` means the request
stopped before it could establish coverage. The tool description directs the
model to narrow the time range, source or predicates and repeat the query.

A release-mode direct scanner probe used the sealed, synthetic 80,000-source
CloudTrail fixture on four logical CPUs. Its one-hour, one-day and seven-day
windows tested both an exact match and an absent value. Each combination ran
three times. The probe includes Parquet authentication and ContentGuard.

| Window | Queries cut off by scan time | Median end-to-end wall time, all six requests |
| --- | ---: | ---: |
| 1 hour | 0/6 | 1.01 s |
| 1 day | 6/6 | 2.34 s |
| 7 days | 6/6 | 2.34 s |

The first one-hour call took 9.52 s including initial authentication of the
case catalog. The scan clock starts after that check. The one-day and seven-day
calls scanned roughly 5,700–6,600 rows at their deadline. The 100,000-row cap
would still prevent an exhaustive seven-day search over this fixture at a
longer deadline. These were fixed probes before activation in the model's tool
catalogue. Measure the actual model's partial outcomes separately.

Keep the two-second default until real turns have been measured. First test
filtering on signed source IDs and time, and add physical pruning for verified
classification columns. For first/last and top-row queries, a later experiment
can use authenticated minimum/maximum times to prove unvisited partitions
cannot change the answer. Preserve a partial result whenever that ordering or
coverage cannot be proved. The observed scan rate implies that an eight-second
budget alone would still inspect only about 23,000–26,000 rows, before any
change in pruning or per-row cost. Increasing the deadline needs its own
measurement and review.
