# Structured Linux observations

The v0.8.6 `event_query` accepts `observation=first_last` with an exact
`entity_kind` of `user`, `account` or `ip` and an `entity_value`.
Use the usual source, parser, predicates, outcome and UTC interval.
Omit `order` and `limit`. The scan retains at most two rows and authenticates
eligible artifacts. Equal timestamps are ordered by source hash and ordinal.
Only a complete scan of the selected authenticated index can establish
the first or last observation in that interval. Otherwise the endpoints
describe inspected rows and the same partial-coverage reasons apply.

A completed zero-result scan can report that the selected category was
absent from the verified rows and suggest the most frequent alternatives
with their counts. Counts are scoped to the selected source/parser and
time range. A partially scanned interval cannot establish absence.
A row-limited Linux SSH query supplements the requested projection with
account, source IP, method and outcome when those values are present after
ContentGuard. Explicitly requested fields and the row, byte and time limits
still apply. Each result retains the same signed source and ordinal pointer.

In three paired one-request DeepSeek Flash tests, adding the SSH fields to
50 synthetic JSON rows added 5,000 bytes and a median of 1,586 reported
input tokens (1,583–1,597). Other prompt content was held fixed and the test
measures the JSON body rather than total spend of an investigation.
