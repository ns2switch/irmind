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
