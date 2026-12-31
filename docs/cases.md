# Cases and logical deletion

A case contains its signed journal, evidence references, Parquet graph, skill
snapshots and subagent branches. Originals outside IRMind's data directory remain
at their recorded locations. Sealing makes a case immutable.

## Model-token allocation at creation

In the new-case form, use **F5** to review or change the token allocation.
The default is two million tokens. Without an organization policy, the
analyst can select up to ten million tokens. An organization policy can
set a lower ceiling. Choosing a larger allocation can increase provider
charges. The approximate range uses typical and long questions under the
selected context allowance, then uses recorded question usage when it is
available in the case. IRMind warns before the allocation is used up.

On the command line, run `irmind case new "Investigation" --scope local --show-budget`
to preview the allocation, optionally with `--model-tokens` to compare a
different value. Remove `--show-budget` to create the case. The selected
amount is recorded in the existing signed case root.

## Capture cases

Use a capture case to keep network totals calculated from the whole capture at import. Create one with `irmind case new --capture "Network capture" --scope "local only"`, or enable capture totals with F4 in the new-case form. Import PCAP or PCAPNG with `irmind ingest <case-id> capture.pcap`. The same case can hold Windows, Linux and CloudTrail evidence.

Capture cases are created with local-only scope and use case format 13. IRMind v0.8.15 cannot verify them or their exports. A standard case can import a capture with a warning and bounded packet scans, which may return partial network summaries. An existing case cannot be converted. To get capture totals, create a local capture case and import the originals there.

## Reopening a large case and consolidating its index

Opening a case authenticates its custody history. The sidebar loads its timeline
when you display it and shows progress while it runs. A preview timeout affects
the timeline alone. Use `/evidence` for the committed decoder record count and
`/graph` for indexed coverage and exact time bounds.

For an unsealed case created by v0.8.2, run
`irmind case reindex <CASE_ID> --source-root <ROOT>` with the original
folder layout and the corresponding IRMind home. The command verifies the
signed chain, original hashes, and signed Parquet artifacts before it writes
a layout bundle. It preserves the original files and the existing signed
Parquet parents. Each active replacement carries the existing
`ParquetArtifactV3` digest, schema, partition, source and mapping bindings
and row count, plus a `ParquetLayoutV1` receipt linking the exact parents.
Run `irmind verify-graph <CASE_ID> --source-root <ROOT>` to reconstruct and
compare with the signed artifacts, including the layout.

Run `irmind ingest <CASE_ID> <ROOT>` against the same folder to resume
ingestion. The folder progress shows signed committed files and bytes, rate
and estimated time for the planned sources. The signed inventory identifies committed sources and IRMind
verifies their originals before skipping them. Keep enough free space for both
the existing files and the new layout. If an original or signed artifact has
changed, recover its verified bytes before compacting. Sealed cases remain
read-only and their signed proof can be checked with the original source root.

A query that reaches its scan budget leaves the case open. Use the launch
options `--timeline-scan-seconds`, `--search-scan-seconds`,
`--graph-scan-seconds` and `--record-scan-seconds` to set the budget for
the corresponding local Parquet scans. The defaults are 20 seconds for
timeline, graph and indexed records, and 30 for text search. All accept
1 to 30 seconds. Chain verification and original record replay have separate
controls. The options preserve the row, file and memory limits.

## Local witness for the case head

At the first complete verification on this installation, IRMind records the
signed head in a local witness authenticated with a dedicated keystore key. An
existing case can be opened as usual and the first-observation notice explains
when this protection starts. The witness stays outside the case and its export.

If the case alone loses valid signed entries after that observation, reopening
reports that the head requires reconciliation. Preserve the case and its
witness while you recover the expected suffix. If the keystore is unavailable,
chain and seal verification can still report what their trusted keys prove.
Restore keystore access before writing. A case transferred without its witness
establishes a new first observation on the receiving installation.

To change the secrets backend, choose **Migrate secrets backend** in
`/settings keystore` and restart. Close other IRMind sessions first. IRMind
keeps the original keystore and verifies the local witnesses in the
destination before selecting it. If the transfer is interrupted, reopen
with the original backend and retry the migration.

Close other IRMind sessions before running `irmind case rotate-witness-key`.
If rotation is interrupted, run the same command to finish it. Verification
is still available while rotation is pending. Writes wait for completion.

A mutually consistent older copy of both the case and its witness can still
verify. Seal the finished case and keep an independently verified export on
separate storage for stronger protection.

## Check the evidence in a case

Run `/evidence` or ask “What have we ingested?” to see the signed source list,
known failed attempts and the committed decoder record count. Use `/graph`
for the indexed event coverage and time range. IRMind
answers these questions locally. The summary has a 25-second budget for
custody verification and counting. If it reaches the budget, the case stays
open and you can rerun `/evidence`. `/evidence <hash>` displays a stored
evidence blob.

When IRMind answers a question about the evidence, look for the full source
SHA-256 and the zero-based record index in `[source-sha256#record-index]`.
Without a supporting record, an answer should state what remains unverified.
`raw_records` uses indexed fields by default. A request for a local original
without session authorization returns an explicitly labeled indexed view.
Use `/verify <root>` to authorize verified originals for this session.

ContentGuard identifies a redaction by field, rule and UTF-8 byte range. To
inspect a complete indexed field before redaction on the local analyst console,
run `irmind raw-records <case-id> <hash> <index> --analyst-field Event.EventData.TaskContent`.
IRMind verifies the citation and prints the value as escaped text for this
explicit command. If the field is unavailable in the index, verify the original
at its authorised root and inspect it locally.

The record index must identify a row within the authenticated source’s signed
record count. Both views and delegated reads use this bound. Replaying a large
original can exceed the 10-second deadline. Use the indexed view to retrieve
the same citation in that case.

## Verify originals stored outside the case

Use `/verify <root>` in the case or `irmind verify <case-id> --source-root <root>`.
Select the root used at ingestion and keep the original relative paths and file
modification times. IRMind checks the signed custody chain and compares the
originals against their signed manifests. Review the counts of checked, missing
and changed files. For an independent check of a portable package, use
`irmind verify-export <package> --expected-key <analyst-fingerprint>`.

A standard export contains the signed source manifests, which commit to the
hash and size of each original. To check the actual bytes of an original kept
outside that package, retain the original separately and verify it against the
case. For an export that carries the original bytes, seal the case and use
`irmind export <case-id> <package> --include-originals --source-root <root>`.
The TUI equivalent is `/export --with-originals <root>`.

### CloudTrail aggregate citations in V12

The local case is the authority for verifying an aggregate, including
the access-key pseudonym binding in the case keystore. Aggregate citations
are labelled **verifiable only in the local case** in the signed report
and in independent V12 verification. V12 continues to verify citations
to individual rows. Independent aggregate recalculation in an export is
tracked in [#539](https://github.com/ns2switch/irmind/issues/539).

## Cases and exports from an earlier version

New cases use format 11, which admits the Windows fields from
`irmind-common-event-v2` alongside events in V1. IRMind can still open and
verify formats 8 and 9. Ingesting Windows events into one of those cases
uses the current Windows rules and omits the V2-only fields. To query those
fields, ingest the originals into a new case. The signed export header
identifies the case format, while the export envelope stays V12.
IRMind v0.8.13 does not admit format 11 cases or exports.

Starting with v0.8.13, new cases used case format 9. IRMind v0.8.13 can
open and verify cases in format 8. It recalculates CloudTrail aggregates for
those cases on demand and records the operation without rewriting earlier
signed evidence. IRMind v0.8.12 rejects cases in format 9. The export envelope
remains V12. For a case older than format 8, verify the originals with its
creating version and ingest them into a new case to work with the current
version.

## Run a signed Sigma scan

Use `/sigma inspect <directory>` to review a local pack. Use
`/sigma import --license <id> <directory>` and confirm the displayed manifest hash
to sign its admission. The case keeps the exact admitted rules in its V12 export
when a run references them.

Run `/sigma run <pack SHA-256> <start UTC> <end UTC>` from an open case. The
v0.7 field table covers the reviewed Windows EVTX Security, Sysmon and PowerShell
channels, Linux authentication, auditd and mapped ECS, AWS CloudTrail, and
Zeek and Suricata DNS, HTTP and connections. It also covers Entra ID sign-in
and audit, Azure Activity, Microsoft 365, Okta, GCP and Kubernetes audit, and
the reviewed Defender, CrowdStrike FDR and eslogger process and related classes.
The [Sigma guide](sigma.md) lists the exact source fields. Coverage depends on the exact logsource, fields and mapping version. IRMind
reports skipped rules, partial scans and rows with unavailable exact fields by
source. A row is indeterminate for a rule when an exact field it needs is
unavailable. This can indicate source manipulation. Review the intact original.
The report explains the coverage gap and cites the signed execution.
Each match proposes an unconfirmed finding tied to an exact evidence row. Review it and
use `/confirm <finding-id>` before publishing a report.

## Publish a signed report

In an open case, use `/report preview en` or `/report preview es`. The report
includes only findings you confirmed that resolve to an exact evidence row.
Check the coverage section for source availability, skill gaps and queries that
reached their result limit.

Use `/report save md en` or `/report save pdf es` to sign and retain the
rendered document in the case. The command shows its SHA-256. Once sealed, the
case includes its published reports in the V12 export. `/verify` checks the
signature, source rows, coverage and rendered bytes. To publish another
revision, use an open case.

## Delete an unsealed case

For a case from v0.7.x, follow the [previous-version deletion guide](previous-versions.md#delete-a-case-from-07x).

From an open case, run `/case delete`. From `/home`, select a case with the arrows
and run `/case delete`, or use `/case delete <title or ID>`. The case list shows
this option in its footer. A sealed case cannot be deleted. A case open or busy in
another process must be closed there first.

The confirmation screen shows the title, creation time, number of sources, journal
entries and storage inventory. Type the **exact title or case ID**, optionally
enter a reason, then choose **Sign and delete** and press Enter. Tab and Shift+Tab
move between fields and options; Esc cancels before signing. There is no model or
subagent tool that can perform this operation.

IRMind verifies the case, signs an Analyst global tombstone and commits it with a
durable deletion intent before removing content. A failed signature removes
nothing. Once that intent is committed, the case disappears from normal lists.
If cleanup is interrupted, startup authenticates the global journal and resumes
it. Pending cleanup remains visible in `/cases deleted`; Enter retries it.

Deletion removes case-private files and case-local database records, including
spools, copied originals, proof packages, skill snapshots and subagent branches.
Shared evidence blobs remain while another case references them. Originals
outside the data directory, other cases, installed skills, configuration and the
global signed journal are preserved. Lock files remain as coordination objects.

## Audit deleted cases

`/cases deleted` shows only authenticated tombstones: identifier, title, creation
and deletion times, previous chain tail, entry/source counts, storage measurements
and optional reason. It cannot restore the deleted evidence. Each tombstone is
signed before cleanup and remains in the global journal.

The inventory distinguishes case-private file bytes, referenced shared-blob bytes
and logical database payload bytes. These are **not** a guarantee of reclaimed
filesystem space: shared blobs may survive and SQLite may retain allocated pages.

## This is not secure erasure

Deletion is logical. SSD controllers, snapshots, backups and modern filesystems
can retain earlier content. Use full-disk encryption and an appropriate retention
policy for sensitive evidence; deleting a case does not guarantee physical erasure.

See [configuration](configuration.md) for the status bar and case budgets.

### Folder imports

Folder ingestion commits recognized sources before asking about unresolved
inputs. In the queue, select an available parser or use Ctrl+S to skip the
current file, Ctrl+O to skip the remaining queue, or Ctrl+N to cycle.
The CLI records an unresolved file as skipped and continues. To retry, use
`irmind ingest <case-id> <file> --parser <parser-id>`.

Checksum and signature companions and recognized collector logs remain on
disk. A matching `.sha256` or `SHA256SUMS` declaration records consistency with
the original bytes. Checksum files cannot authorize ingestion or access
outside the import. Checksum mismatches are highlighted in the import result
and `/verify`. The signed audit carries each disposition and integrity result.

## Reconstructing older cases

`verify-graph --source-root` reconstructs the signed Parquet projections and
compares them byte for byte. It needs the exact recorded decoder and mappings.
If an implementation is unavailable, the CLI reports a compatibility error
with exit status 4. Use the IRMind version that created the case, with its
matching EVTX helper. This error does not indicate evidence alteration.
You can still query the signed projections, use `verify --source-root` to
check the chain and the originals, and use `verify-export` on an existing
export. An integrity mismatch is reported separately.

For cases with a native key index, full `verify --source-root` also tries to recalculate the index from the originals. If the recorded decoder or mapping is unavailable, the command checks the originals and the signed artifact hashes. It reports that recalculation requires the IRMind version that created the case and its matching decoder. Use `--json` for the same verification status in structured output.
