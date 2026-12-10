# ESE and browser evidence proposal

[Español](../es/development/database-evidence-roadmap.md)

## Windows ESE

| Order | Artifact | First useful projection |
| --- | --- | --- |
| 1 | SRUM, `SRUDB.dat` | Application and security principal, time interval, interface, bytes sent and received. Keep unresolvable application and SID references as identifiers. The interval counters do not establish individual connections. |
| 2 | User Access Logging, `SystemIdentity.mdb`, `Current.mdb` and GUID-named databases | Client address and identity, server role, first and last observed access and counts when present. Distinguish the rolling view from historical records and deduplicate only with verified record identity. |
| 3 | Legacy IE and Edge, `WebCacheV01.dat` | Visits and cache metadata from approved containers. Exclude cookie values, request headers and bodies. |
| 4 | Windows Search, `Windows.edb` | Item identifier, type, path and available dates. Exclude indexed mail bodies, document contents and credentials. Qualify separately by Windows build and storage format. |
| Later | File History catalog | File version and backup location metadata. Keep it separate from a file open or execution. |

SRUM is the first native slice proposed for v0.9, followed by UAL after its own qualification.
Active Directory `ntds.dit` is deferred. Its potential scope is account and
group metadata, creation and modification times, and named logon attributes
with their replication semantics. A future reader would need a closed
attribute allowlist enforced before value materialization, without arbitrary
table dumps or column enumeration by a model. Password hashes, key history,
secret and encrypted attributes remain outside that design. If the reader
cannot demonstrate structural exclusion, the file remains out of scope.
[Microsoft UAL guide](https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/final/en-us/microsoft-brand/documents/IR-Guidebook-Final.pdf#page=10).

Acquire the database and available transaction logs separately with SHA-256.
On a dirty shutdown, mark a database-only view as partial. Committed operations
still present only in logs are absent, while pages already flushed can reflect
different points in recovery. If no consistent read is possible, record that
result. A later replay experiment would use hash-linked working copies and a
separate recovery contract. The original remains read-only.

| Reader | License and implementation | Qualification |
| --- | --- | --- |
| Narrow Rust reader | Can forbid unsafe in IRMind's code. IRMind would maintain the page, tree, column, long-value and compression logic. | Smallest feature surface. Requires differential tests for revisions, checksums, dirty state, compression and malformed bounds. |
| Existing Rust readers | Sootmark's `ese` (MIT or Apache-2.0) advertises a dependency-free read-only implementation. `ese-parser` 0.1.0 (MIT) provides headers and page reads. The older Stroz Friedberg workspace (Apache-2.0) has platform-specific native build dependencies. | Audit licensing and transitive unsafe at the selected revision. Sootmark reports 7-bit and classic XPRESS coverage and unsupported XPRESS9/10. Compare those modes using synthetic Windows 10 and 11 fixtures. |
| `libesedb` | C library under LGPL-3.0-or-later with separate tool licensing. It would run as a read-only, resource-bounded helper under verified process containment. | Useful reference for classic layouts and compression. Verify XPRESS9/10 support explicitly. Review distribution obligations and the C and transitive surface. Upstream describes the project as experimental and support for very large databases as work in progress. |

The source review found no Rust `unsafe` declarations or blocks in Sootmark
`ese` at `3570ed9280f7` (2026-10-04). At `4cec464e472f` (2025-10-29),
Stroz Friedberg has unsafe Windows API calls, decompression and time conversion.
`libesedb` had upstream activity in November 2026. Its C code still needs the
helper boundary. Sootmark reports comparison with `libesedb` across 159 tables
and 51,041 rows. The comparison covers file format revisions 0x11, 0x14 and
0x50, including dirty databases and classic compression. This is coverage
evidence from upstream. IRMind throughput and XPRESS9/10 remain unmeasured.
[Sootmark source and comparison](https://github.com/Sootmark/ese/tree/3570ed9280f7) ·
[Stroz Friedberg source](https://github.com/strozfriedberg/ese_parser/tree/4cec464e472f) ·
[libesedb source](https://github.com/libyal/libesedb/tree/79d84b552065).

Start by testing Sootmark against the isolated `libesedb` reference and a
Windows reference on copies. Record table and row agreement, unknown encodings,
peak RSS, rows per second, elapsed time and linked size in release builds.
Separate cold I/O from decoding. Include 4, 16 and 32 KiB pages, long values,
7-bit and XPRESS variants, dirty files, cycles, impossible offsets, malformed
checksums and expansion limits. Performance and production dependency approval
remain open. [Sootmark ESE](https://github.com/Sootmark/ese) ·
[ese-parser](https://docs.rs/crate/ese-parser/0.1.0) ·
[Stroz Friedberg](https://github.com/strozfriedberg/ese_parser) ·
[libesedb](https://github.com/libyal/libesedb) ·
[Compression variants](https://github.com/StrongWind1/ntcompress).

For an interim workflow, process SRUM with SrumECmd and UAL with SumECmd on
working copies. Record tool versions, source and derived hashes, and whether
replay or repair was performed. The EZTools adapter recognizes SrumECmd
output. Qualify SumECmd columns and Windows Search exports before declaring
typed mapping coverage. SQLECmd's Search maps apply to SQLite storage
identified by magic, and an ESE `Windows.edb` requires an ESE-compatible
exporter such as `esedbexport`, with selected output processed locally before
ingestion. [SrumECmd](https://github.com/EricZimmerman/Srum) ·
[SumECmd](https://github.com/EricZimmerman/Sum) ·
[SQLECmd maps](https://github.com/EricZimmerman/SQLECmd/releases).

## Browser evidence

For v0.9 or later, start with Chromium-family `History` visits and downloads and Firefox
`places.sqlite` visits and bookmarks. Add search records from approved
tables, then Chromium Top Sites, Shortcuts, Network Action Predictor,
extension metadata, selected Preferences and Sessions. Firefox also needs
downloads, selected extension metadata, and sessionstore metadata. Keep
`formhistory.sqlite` value extraction outside the first slice. Add Safari
`History.db` and bounded `Downloads.plist` later. Legacy IE and Edge depend
on the ESE WebCache work.

Use closed file, table and column lists. Exclude Login Data, saved passwords,
cookie values, sensitive autofill and payment data, and profile keys in Local
State. Sessions and Preferences require an allowlist before extracting any
values. Cookie metadata can be reconsidered only if the reader structurally
excludes value columns. Neither the model nor any diagnostic receives these
secrets.

Acquire the database and any WAL or journal from a coherent snapshot. Hash
each file separately. Open isolated copies with read-only handles, or use
SQLite immutable mode on a verified stable snapshot. A native helper may use
private scratch to build transient state and cannot create WAL or SHM alongside
evidence. Accept only checksummed WAL frames up to the last complete commit
compatible with the captured database. A missing or mismatched companion
produces a partial view. A rollback journal is a separate recovery decision.
[SQLite WAL](https://www.sqlite.org/wal.html) ·
[SQLite file format](https://www.sqlite.org/fileformat.html) ·
[SQLite open flags](https://www.sqlite.org/c3ref/open.html).

| Reader | Qualification |
| --- | --- |
| Narrow Rust reader | A fixed B-tree scanner avoids a SQL interpreter. IRMind must implement bounds and validation for varints, overflow, the schema, WAL and hostile page graphs. |
| Pure Rust crate | `sqlite-read` 0.1.0 (MIT) is a young read-only file and WAL reader that advertises no dependencies or unsafe. Compare it with the reference on snapshots and fuzz malformed pages and sidecars. A full Rust engine is a larger dependency and SQL surface. |
| SQLite in an isolated helper | Public-domain SQLite C is the format reference. Allow fixed read-only queries, deny extensions and arbitrary SQL, disable trusted schema and bound page cache, result count and deadline. Qualify containment on every enabled target. |

`sqlite-read` published its first version on 2026-12-04. Sootmark's
read-only SQLite reader is another small Rust candidate. A source scan at
`a42d88199a70` (2026-10-04) found no Rust `unsafe` declarations or blocks.
SQLite C is maintained independently and has the broadest compatibility as a
reference. Rust source scans establish neither bounds safety nor compatibility
with malformed input. Test the narrow candidates before choosing either for
production. [sqlite-read release](https://docs.rs/crate/sqlite-read/0.1.0) ·
[Sootmark SQLite source](https://github.com/Sootmark/sqlite/tree/a42d88199a70) ·
[SQLite release history](https://www.sqlite.org/changes.html).

Use the same synthetic snapshots to compare pinned candidates for exact row
agreement, WAL isolation, throughput, linked size and peak RSS. Record
read-only and malformed-input test results. [sqlite-read](https://docs.rs/crate/sqlite-read/0.1.0) ·
[SQLite security guidance](https://www.sqlite.org/security.html).

Timestamp control vectors use UTC and checked conversion with source precision.
Reject overflows, nonfinite floats and ambiguity over missing values. Use
per-field presence rules since zero can also be a format sentinel.

| Source representation | Synthetic input | Expected UTC |
| --- | ---: | --- |
| Chromium WebKit microseconds since 1601 | 11644473600000001 | 1970-01-01T00:00:00.000001Z |
| Firefox PRTime microseconds since 1970 | -1 | 1969-12-31T23:59:59.999999Z |
| Safari seconds since 2001 | 0.125 | 2001-01-01T00:00:00.125Z |

Project visits, downloads, searches and extension installation only when the
source establishes the event. An observed extension without installation time
is a snapshot observation. For both proposals, preserve CommonEvent and add a
contract for a coordinate that resolves source SHA-256, table and record
identifier. WAL-derived citations also identify the WAL hash and applied
commit. Examples and evaluation inputs use synthetic records.

URLs, titles and search strings remain untrusted. A future ContentGuard
contract can present bounded typed URL components, with userinfo and secret
query values omitted, while screening the decoded text and concatenations
across fields. Test confusables, encoded instructions, splitting between
fields and large URL-heavy tables. Preserve access to the verified original
for local analyst inspection under existing custody. For interim use, run
Hindsight or KAPE tools on controlled copies and produce allowlisted
visit/download output. Existing plaso and EZTools adapters cover recognized
schemas, so qualify any new browser projection against synthetic fixtures
before claiming coverage. [Hindsight](https://github.com/RyanDFIR/hindsight).
