# Derived text search index

Status **Design approved. Prototype dependency approved. Production pending**.
Qualify for v0.8.6 after v0.8.4 and the scheduled PCAP patch.
The contract leaves case 8, V12, the custody ledger, and export verification
as they are. Release qualification controls activation.

## Authority and coverage

Signed Parquet is authoritative. The cache stores a reference to the source
SHA-256 and zero-based ordinal under the authenticated artifact generation.
A reference also carries a disposable artifact and row position hint. The
index holds terms and pointers. It returns neither stored evidence text nor
names of local paths. Every displayed row must be authenticated and checked
against the query and scope before citation. ContentGuard receives the verified
Parquet row under the same nonce wrapper and rules as the current search.

Coverage is a set of fully indexed active artifact digests derived from a
verified custody snapshot, with row counts and a search schema version.
A new source or superseding artifact invalidates the affected coverage. An
unrelated ledger append leaves coverage reusable. A cache miss is conclusive
only when the authenticated scope is complete and the query plan guarantees no
false negatives. Otherwise the engine searches uncovered partitions using the
existing Parquet path. If its budget expires or a partition cannot be verified,
the response says that coverage is partial, including when there are zero hits.
A bad candidate emits a fixed index inconsistency code, invalidates the affected
segment, and falls back. No index file path goes into the diagnostic or model.

## Directory, provenance and concurrent readers

Use `tantivy =0.27.0` with `default-features = false` and `lz4-compression`.
The custom `Directory` uses normal file reads and immutable owned byte ranges.
It accepts an engine-generated list of relative segment file names and metadata
files. Open beneath the private cache root without following links or reopening
by name. Reject traversal, unexpected files, special files, and links. Verify
size and full-file SHA-256 from the opened file before Tantivy receives a byte.
During that pass, retain a SHA-256 per 64 KiB chunk in process memory. Subsequent
range reads copy bytes from the same descriptor, check every covering chunk,
and return owned buffers. A replacement or mutation fails closed even when it
occurs after the full-file check. Apply the same rule to the Tantivy metadata
files. Never pass an unverified on-disk buffer to Tantivy, even to inspect magic.

Record every file SHA-256, size, generation, schema, case ID and coverage in
an atomic transaction in the case database. A case database digest alone
cannot attest origin. An attacker with write access to the cache and case DB
could replace both the bytes and their digest. Before accepting a generation
from disk, authenticate its canonical manifest using a domain-separated
HMAC-SHA-256 tag and a per-installation key held in the existing keystore.
Bind the manifest to the authenticated artifact cover set and its case UUID,
including every index file and its size. Create that tag only for IRMind-built
segments after authenticated Parquet indexing and durable file publication.
It is cache authentication, never an Analyst signature or a custody receipt.
The executing process and the keystore are trusted. A locked or unavailable
keystore, failed tag, outdated schema or mismatching digest sends the search
to Parquet. A process may reuse verified handles only while its generation and
key epoch remain active and the keystore is unlocked. Tests must include a
forged file with a recomputed database digest and a mutation after verification.

### Cache key derivation and rotation

On the first attended cache build with an unlocked keystore, generate a
32-byte root using the operating-system CSPRNG. Keep the root and a monotonically
increasing unsigned 64-bit epoch in one dedicated keystore entry for the text
index. The entry is available to the local cache service. It is separate from
tool, provider and signing credentials, including the Analyst signing key.
With HKDF-SHA-256, use the root as input key material and ASCII
`irmind-text-index-root-v1\0` as salt. The info is ASCII
`irmind-text-index-manifest-mac-v1\0`, the 16 canonical case UUID bytes and
the 8-byte big-endian active epoch, in that order. Each `\0` denotes a single
zero byte. The 32-byte output is the per-case HMAC key. Use fixed domains,
constant-time tag validation and zeroize transient key buffers. Keep key bytes
out of the index, case database, logging and export. The manifest includes
the public key epoch.

Rotate on an explicit attended cache-key reset, keystore recovery without
the cache root, suspected key exposure or a change to the derivation version.
Persist the new root and next epoch in one keystore operation, then discard
old handles and lazily rebuild against signed Parquet. A restored or missing
entry without a trustworthy previous epoch starts a fresh root and cache
namespace. A previous root or epoch never validates a current generation.
Normal app releases, index rebuilds and Analyst key rotation do not rotate this
key. While the keystore is locked, reads use Parquet and cache builds do not
start. Readers clear key material and close verified handles on lock.

One writer holds an exclusive cache lease and builds a new generation in a
private staging directory. Readers retain a consistent generation and can
run concurrently. Commit manifest and coverage only after durable publication.
A crash leaves the previous generation usable and only committed, authenticated
batches resumable. A sealed case can rebuild this disposable cache. The cache
stays outside seal inventory, export, and case replay. The `reindex` proposal is
`irmind case reindex <CASE_ID> --search`, with a separate case-scoped lease and
operation progress. It does not change originals or signed artifacts.

## Query behavior

Preserve the current case scope, time filter, deterministic order and
all-words behavior of unqualified text terms. The planner accelerates legacy
queries only if its postings are a proven superset of legacy matches. It
falls back for legacy substring queries it cannot represent without false
negatives. Use typed exact fields for the following opt-in terms. No dynamic
Tantivy query expression or evidence field name is interpreted as query code.

| Term | Exact normalization |
| --- | --- |
| IPv4 and IPv6 | Parsed address family and binary address. Equivalent IPv6 spellings share a term. No prefix matching by default. |
| Hashes | Algorithm and byte length, lowercase hexadecimal. |
| ARN | Preserve character case and the complete colon/slash structure. |
| Windows paths | Preserve the original value and provide an explicit invariant case-insensitive lookup matching Windows semantics. Keep path components and drive/UNC distinctions. |
| Unix paths | Preserve case, leading slash, and components. Never resolve a path as part of search. |
| Domains | ASCII case-insensitive labels with a documented IDNA normalization rule and single trailing-dot treatment. |
| Accounts | Preserve scope and distinguish `DOMAIN\user` from `user@domain`. Fold only for sources with established case-insensitive account semantics. |
| Event IDs | Canonical decimal value, with channel/provider available as separate selectors. |
| User agents | Exact complete value plus the legacy text representation. |

Exact IP `10.1.2.3` must never match `10.1.2.30`. Test mixed case and equivalent
IPv6, ARNs with case-sensitive resources, path separators, Unicode and control
characters, domain confusables, and channel-scoped numeric event IDs. Bound the
query to 4 KiB total, 12 literal or exact clauses, and 1 KiB per term. Reject
wildcard, fuzzy, regex and recursive expression syntax in the exact interface.
Legacy literal matching keeps its existing bounds and fallback behavior. Any
planning or collection limit must be visible as partial coverage.

Group candidates by authenticated source and artifact. Read necessary Parquet
page groups once per artifact using the verified page index. Fall back to
bounded sequential reading for artifacts without suitable indexes. Check each
row's hash, ordinal, scope and full predicate. A bad or skipped row cannot make
an empty response conclusive. The target is to verify 50 displayed rows in less
than 300 ms on the 80,000-source fixture, including clustered and scattered
results. Report cold digest validation separately and count it in cold
end-to-end latency. A supposedly warm measurement starts with authenticated,
unchanged file descriptors. Target end-to-end search is less than 1 s. Retain
50 rows per request at most, with the smaller existing limit for each caller.

## Resource and release qualification

Start with one writer per case, an initial 64 MiB writer allocation and at
most four indexing workers drawn from `max_parallel_workers`. The allocation
is divided across the writer threads. Use one low-priority merge at a time
from the same worker budget. Bound input queues and verified range buffers,
and charge temporary merge bytes alongside active and staged segments. Report
process RSS separately from Tantivy's writer allocation. Enforce the documented
writer and queue limits before admission. Qualify actual RSS on each profile
before selecting the production limits. Run indexing in the background after
signed Parquet is published. A delayed or failed build cannot delay custody.
Reserve disk for old, staged and merged segments before starting a batch. For
low disk or I/O failure, abandon that batch, preserve the old generation, and
return to Parquet with a fixed notice. Do not write an index-failure receipt to
the signed chain.

Qualify on synthetic gzip CloudTrail in release builds on four logical CPUs.
Use 80,000 sources and the 10,000-source volume profile with realistic record
sizes. Report the median of three runs and individual runs for build duration,
ingest with and without the cache, size relative to Parquet and compressed
input, peak RSS, open/verification cost, end-to-end search, and the 50-row
verification phase. Use empty, selective, ubiquitous, and partial-coverage
queries. Compare exact ordered citations with the existing search and identify
every intentional exact-mode difference. Zero unverified results may escape.
Test deletions, truncations, schema/version differences, forged pointers,
whole-file and post-open mutations, interrupted writes, resume, disk pressure,
sealed-case rebuild, simultaneous readers, and adversarial query shapes. The
corruption fixtures exercise IRMind admission and fallback, with rejection
before invoking Tantivy. Verify reproducible release builds and linked size
with and without the feature on all five distribution targets.

## Dependency review available now

The standalone graph resolved 121 packages across targets. On the measured
registry snapshot, `cargo-audit` and IRMind's `cargo-deny` policy passed. Cargo
feature trees for all five target triples showed `safe-decode`, `safe-encode`
and `checked-decode` unified for `lz4_flex 0.14.2`. The evaluated graph excludes
`memmap2`, `zstd`, `zstd-sys` and `cc`. Tantivy declares MIT and Rust 1.88.
Resolved MSRVs reach Rust 1.90 in this standalone graph. The inventory includes
versions, licenses, checksums, target feature/edge sets and lexical candidates
for unsafe review. A source scan can include target-gated items and tests.
It does not establish which unsafe paths are linked or reachable. The full
release graph, reachable unsafe review and both audits are acceptance gates.
Release 0.27.0 includes fixes involving corrupt indexes and pathological query
parsing. This reinforces the need for the admission boundary and fixed query
planner. The supplied scratch figures of 7.4 s / 104 MB at 1M rows and
32.3 s / 409 MB at 4M rows, with query times of 0.01–22 ms and about 6 MB linked,
are standalone figures. They exclude IRMind custody verification, custom
Directory and the recovered-capacity path. Integrated qualification follows
contract and dependency approval.

[Dependency inventory](tantivy-0.27.0-dependency-review.json) · [Tantivy 0.27.0 release](https://github.com/quickwit-oss/tantivy/releases/tag/0.27.0) · [LZ4 features](https://docs.rs/crate/lz4_flex/0.14.2/features)
