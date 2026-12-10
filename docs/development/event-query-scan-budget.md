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
## Verified pruning follow-up

The scanner first selects partitions and source/decoder bindings from the signed
catalog. It then verifies the Parquet digest before reading footer statistics.
Exact group time bounds include the full sub-microsecond interval. Missing,
inexact or nullable bounds remain eligible. After observing an additional
matching row beyond the requested limit, the scanner can exclude strictly
later groups for oldest-first results and strictly earlier groups for
newest-first results. Ties still compete by source hash and ordinal.

The same six probes with three repetitions each on 80,000 synthetic sources
went from 12 to 6 time-limited results. Positive one-day and seven-day probes
returned the requested ten rows in median 0.386 s and 0.390 s, respectively,
with an observed additional match and `row_limit`. All six negative day and
week probes exhausted the two-second scan. A direct count of the synthetic
inputs found 40,344 records in one day and 283,824 in seven days.

An isolated release build with a 20 s scan allowance stopped at `scan_limit`
in all three negative one-day probes after 23,790 rows. The median wall time
was 8.43 s and the range was 8.30–15.77 s, including catalog work. The
128 MiB scan byte allowance was still active. A higher timeout alone cannot
qualify the one-day negative probe.

Keep the shipped 2 s limit pending review. After eliminating avoidable
decoding, evaluate a 10 s default and a 30 s maximum for the scan itself.
Retain the row and byte ceilings and confirm both positive and negative
coverage before adopting a larger time window.

## Authenticated page reads

The scanner checks the whole artifact digest before reading page statistics or
offsets. It keeps null timestamps and both boundary microseconds for the exact
row check. For a wide group, it can read time coordinates and divide selected
rows at the projected column's page boundaries. The byte accounting includes
compressed pages, decoded pages and dictionaries. Each read remains bounded
by 3 MiB and the scan retains its 128 MiB and 100,000-row ceilings. When safe
page selection is unavailable, the original bounded group read or partial
result applies.

The sealed synthetic 80,000-source CloudTrail fixture was queried again in
release mode. Each cell represents three repetitions. Positive probes
returned ten rows and an observed additional match, reported as row-limited.

| Window | Median positive wall time, default | Median negative wall time, default | Negative result |
| --- | ---: | ---: | --- |
| 1 hour | 0.376 s | 1.080 s | Complete |
| 1 day | 0.388 s | 2.341 s | Time limit |
| 7 days | 0.394 s | 2.349 s | Time limit |

The first positive query took 8.30 s including the initial case-catalog
authentication. The isolated 10 s and 30 s trials with the existing byte
ceiling stopped at roughly 23,905 rows on the negative one-day and seven-day
probes in 8.55–8.88 s. A separate 30 s experiment with 256 MiB remained partial
at 34,866 rows for one day and 47,936 rows for seven days. The source fixture
contains 40,344 and 283,824 rows in those windows, respectively.

Keep the shipping bounds. The measured wider scans need a way to exclude rows
by their actual predicate before loading the full presentation columns.

## Classification before presentation

On artifacts that carry authenticated page indexes, the scanner can check
category, event type and outcome from bounded classification pages before
loading the text column. Source-field predicates still require the authenticated
record and its screened presentation. This preserves partial coverage when
ContentGuard makes a requested value unavailable.

The same 18 source-field probes on 80,000 synthetic sources had six
`time_limit` outcomes, all in negative one-day or seven-day queries. An
additional 18 probes filtered by signed classification and requested the
same displayed field. The positive queries returned ten rows and an observed
extra match. The negative one-day queries completed with a median of 0.729 s
and the negative seven-day queries stopped at `scan_limit` in 0.777 s median
after 47,870 rows. The 2 s and 128 MiB bounds remain in force.
