# Tantivy search parity across exact and substring queries

Prototype qualification for the release after v0.8.8. Production dependency
approval remains separate. Ordinary `text_search` keeps its Parquet substring
semantics. Exact predicates have explicit types and can use a verified index
covering the whole requested scope.

## Policies compared

- **Trigram prefilter.** Store unique ASCII trigrams folded byte by byte.
  Query up to 16 trigrams conjunctively. An over-limit row carries a term
  that makes it a candidate for every supported substring query. Short or
  non-ASCII queries go directly to Parquet, as do sets with more than 8,192
  candidates. Confirm every candidate with the same case-insensitive
  substring predicate on the authenticated Parquet row.
- **Exact-only routing.** Use the exact field in the verified index for an
  explicitly exact IP predicate and verify its hits against Parquet. Queries
  asking for a substring always go through Parquet. In particular, a
  substring of an IPv4 address can match a longer address.

Both routes require the case head and matching coverage. Index corruption,
missing postings due to an incomplete build, a mismatched scope or an
unauthenticated generation must trigger the Parquet route. A comparison stage
that cannot complete reports partial coverage, including for a negative query.

## Signed Parquet sample

Three release processes, each authenticating the existing synthetic sealed
80,000-source case and comparing the same fully covered selected scope of
120,472 rows in 145 signed Parquet artifacts. The probe verifies the index
directory before opening it and then authenticates the artifact, source hash
and bounded ordinal of candidate rows. Each result set is checked against an
independent Parquet scan of the same scope. There were zero differences in
60 comparisons across the two routes, ten queries and three repeats.

| Measure, median of three | Exact-only | Trigram prefilter |
| --- | ---: | ---: |
| Cache bytes | 2,866,137 | 10,703,002 |
| Build, write and authenticate | 1.07 s | 8.22 s |
| Exact IP, 3,386 hits | 311 ms | 247 ms |
| Exact IP, zero hits | 0.070 ms | 0.070 ms |
| Same address as substring, 32,338 hits | 266 ms | 270 ms, Parquet fallback |
| Negative ASCII substring | 259 ms | 259 ms |
| Two-character substring | 149 ms | 148 ms, Parquet fallback |

The positive exact times include verification of all 3,386 rows. Negative
trigram lookups still inspect rows marked for overflow. Parquet was scanned
first for comparison, so the latency columns describe a warmed case. The
first Parquet pass measured representative query medians from 315 to 546 ms.
Index size refers to the sampled scope, with segment layout variation across
runs. These figures do not qualify memory or latency for the entire case.

Choose exact-only routing. The tested trigram prefilter used 3.73 times the
disk and 7.72 times the build time, with no material gain for the tested
substring queries once all candidates were verified. Keep the explicit type
distinction between exact forensic values and text substrings. Extend testing
to exact terms and fields, the full case and the five release binaries after
the bounded engine opening is ready.

Run the probe with the sealed synthetic home, its case ID and trusted public
fingerprint, the mode `substring-parity` and an empty scratch parent. Build
`signed-parquet-probe` from the prototype manifest using the release profile
and feature `index-search`.

## Whole sealed case

The `substring-parity-full` mode selects every active signed artifact in
the case. Three release processes on four logical CPUs each checked 3,246,240
rows in 3,390 Parquet artifacts covering all 80,000 sources. To avoid holding
millions of matching rows in memory, the probe compares both the count and
the SHA-256 of the full ordered coordinates. Each coordinate includes the
artifact and row, source hash and committed ordinal. All 60 comparisons
matched the independent authenticated Parquet results.

| Measure, median of three | Exact-only | Trigram prefilter |
| --- | ---: | ---: |
| Cache bytes | 75,846,171 | 289,234,843 |
| Build, write and authenticate | 18.40 s | 192.26 s |
| Exact IP, zero hits | 0.021 ms | 0.051 ms |
| Exact IP, 80,864 hits | 10.00 s | 9.97 s |
| Same address as substring, 934,720 hits | 7.28 s | 7.29 s |
| Negative ASCII substring | 7.61 s | 7.31 s |
| Two-character substring | 3.82 s | 3.96 s |

The timings are warm and exclude the one-time authentication of the signed
catalog. Both variants fell back to Parquet for the common exact IP above
the candidate limit, and for all tested substrings in the full scope.
Trigram overflow rows alone defeated the candidate limit for the negative
ASCII queries. The full-scope experiment confirms the recommendation
for exact-only routing. Cached negative answers apply only to explicit
exact predicates with complete verified coverage. Substrings stay on
Parquet, including a negative search that cannot be expressed as an exact
predicate. This is a standalone prototype and neither these three runs
nor the sample qualify the production memory budget or distributed engine.

## Bounded sampled trigrams compared with both other routes

Store a deterministic quarter of ASCII trigrams as packed numeric terms.
The two release profiles capped each row at 8 KiB and 512 sampled terms,
or 16 KiB and 1,024 terms. Every row that exceeds either bound contributes
an overflow marker and stays a possible match. Use up to 16 selected terms
per ASCII query between 3 and 256 bytes. Route short, longer, Unicode or
unsampled queries to Parquet. Fall back above 8,192 candidates or when the
index coverage is incomplete. Confirm each candidate against the signed
Parquet row with the ordinary substring predicate.

Each bound ran three times over all 80,000 sources, 3,390 signed Parquet
files and 3,246,240 rows. All 120 complete comparisons across the two
bounds, two index modes, ten queries and three repeats matched the Parquet
count and ordered coordinate digest. The following table compares the
three routes in the 1,024-term series. Size measures the extra index cache.

| Median | Parquet | Tantivy for explicit exact queries | Tantivy with sampled trigrams |
| --- | ---: | ---: | ---: |
| Extra cache | 0 MB | 75.63 MB | 136.67 MB |
| Build and authenticate cache | — | 23.00 s | 43.85 s |
| Explicit exact IP, zero hits | 16.84 s | 0.044 ms | 0.042 ms |
| Explicit exact IP, 80,864 hits | 15.78 s | 11.63 s, Parquet | 11.35 s, Parquet |
| Negative ASCII substring | 12.66 s | 8.16 s, Parquet | 9.17 s, Parquet |

Parquet runs first to establish the reference, so the subsequent fallback
scans have a warmer cache. An index speedup applies only to rows marked
`index=true` in the output. Both trigram bounds fell back on all seven
substring queries at full scope. At the higher bound 80,000 rows still
required the overflow posting, which alone exceeded the candidate cap.
The smaller cache reached 136.66 MB and 34.95 s build time in its own
series, alongside 75.87 MB and 16.89 s for the exact-only cache. The
1,024-term comparison process reached a median 842.6 MiB RSS, including
the authenticated catalog and all comparison stages. This measures the
whole comparison harness. The combined normal engine session still needs
its own memory and distribution checks.

Recommend exact-only routing for explicit forensic predicates when the
verified cache covers the scope. Keep all existing substring requests
on Parquet, including negative queries. This preserves current substring
results and avoids a 1.81× cache with no indexed substring result on this
profile. Release qualification still needs the combined bounded engine,
full search session RSS and reproducible binaries on all five targets.

## Production decision

Tantivy is deferred. Restricting indexed terms protects memory and disk
usage, but every overflow row must remain a candidate to preserve
substring semantics. In the 80,000-source run, that candidate set alone
exceeded the 8,192-row limit. Short strings and Unicode also require the
existing scan. Raising the cap would increase verification work without
removing that coverage obligation. For exact predicates the relevant
comparison is production `event_query` with authenticated pruning; the
incremental benefit does not justify the new dependency and linked
binary increase for the current release line. Keep the prototype as a
reference and evaluate the existing Parquet Bloom filters independently.
