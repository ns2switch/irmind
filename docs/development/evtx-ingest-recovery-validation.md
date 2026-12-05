# EVTX recovery validation

The inputs in this validation are synthetic. The measurements compare the
published v0.8.0-rc.1 distribution with a local build of the same EVTX ingestion
code. They establish how those builds handle the selected samples.

## Reproduction on v0.8.0-rc.1

| Synthetic input | Result before the fix |
|---|---|
| Structurally valid Security log, dirty flag set, all CRCs correct | Both events indexed |
| Dirty log with stale file-header fields and CRC | Autodetection did not select EVTX. A forced selection erroneously demanded a seekable input even though the source was a regular file. |
| Dirty log with one corrupt chunk or a partial last chunk | The helper failed the file, including its intact chunk. A mixed folder with this failure published no rows. |
| 4,096-byte header with one empty 65,536-byte chunk | An initialized chunk and a zeroed unused slot both produced zero decoded events. The mapped ingestion rejected both as invalid format. |

The flag is outside the file-header CRC coverage. A correct dirty flag alone
did not cause rejection. The decoder could enumerate the physical chunks, but
the caller required a valid file-header CRC and a whole-chunk file length
before calling it, then treated every chunk error as a whole-file failure.
The map-side path also rejected every source with zero accepted rows.

After rebasing the recovery build on main with the investigation-tool fix
(#472), a mixed folder of eight synthetic EVTX files ingested all six files
with records. Before the approved empty-source receipt was implemented, the
two valid empty logs were signed as failed folder outcomes. The case held 15
indexed records; `/verify` authenticated 46 audit entries and all six
accepted originals. The two failed files did not roll back their siblings.
The current build accepts both empty fixtures with zero rows and signs one
`evtx-ingest-summary-v1` receipt per source. Tests cover a zero-only case and
a mixed empty and nonempty case through rebuild, seal, and V12 export.

## Folder ingestion on v0.7.5

A folder containing a clean synthetic Security log and
`dirty-circular.evtx` is enough to reproduce the early abort. In a separate
synthetic case, `irmind ingest <case-id> <folder>` exited with status 1 and
`mapping output does not match the decoded source`. Neither path received a
signed source manifest or folder disposition in the two-file reproduction.

A larger run used 703 synthetic inputs with repeated basenames in distinct
directories. It mixed valid empty logs, event-bearing logs with different
hashes, identical event-bearing logs, and circular, corrupt-chunk and partial-tail
fixtures. The same error ended the run after 215 signed source manifests and
409 signed decoder rejections. The folder wrote no disposition records or
final summary. The remaining 79 entries had neither a source manifest nor a
decoder rejection. The recovery build recorded a result for all 703 paths
on the same input. It accepted 623, including 405 empty logs, and recorded
80 event-bearing duplicates as already indexed in the folder summary.
Verification authenticated all 623 accepted originals. `verify-graph`
rebuilt and compared the artifacts for all 218 sources with events. No
path was left unaccounted for in that run.

The old decoder traversed circular chunks in logical order and supplied
their physical offsets in decreasing order. The mapping accumulator
rejected that sequence before the folder could finalize its results. The
decoder now emits physical offsets in order. The folder retry also reads
its signed results before retrying a group, so a duplicate found later
cannot cause earlier files to be indexed or counted twice. The signed
chain still rejects inconsistent custody.

The CLI regression tests 700 EVTX paths with repeated names under distinct
Unicode directories. It authenticates 698 source manifests and EVTX
receipts, including 694 zero-record files, and two signed dispositions.
One disposition is for a byte-identical positive log already indexed, and
one is for a file truncated before its first complete chunk. It also
checks a dirty circular log, a recoverable corrupt chunk and a recoverable
partial tail. The CLI reports both dispositions in its final summary and
exits with status 1. The test verifies the originals, seals the case and
verifies the export. A separate single-file attempt also returns status 1
with the fixed truncation diagnostic.

The portable verifier also replays the authenticated EVTX receipts when it
reconstructs a report checkpoint. A separate mixed empty and nonempty
fixture publishes signed Markdown and PDF, verifies the case, seals it and
verifies the V12 export with the pinned analyst fingerprint. Omitting the
receipts from the verifier's checkpoint view reproduces an invalid chain
at sequence zero. The correction preserves the package and receipt bytes.

## Reference readers

Regenerate the small input files using `python3 scripts/generate_evtx_recovery_fixtures.py`.
All readers processed the same data. The clean control consists of the
header and complete chunk from the truncated-tail fixture, with the dirty
flag cleared. Counts below are records emitted by the reader. A reader can
emit a record even when it reports an invalid checksum.

| Fixture | IRMind RC1 | Local recovery build | EvtxECmd 2026.11.0 | python-evtx v0.8.1 default / scan inactive | evtx 0.15.1 with CRC validation |
|---|---:|---:|---:|---:|---:|
| Clean control | 2 | 2 | 2 | 2 / 2 | 2 |
| Stale dirty header, two physical chunks | Rejected | 4 | 4 | 0 / 4 | 4 |
| Dirty, failed CRC on one of two chunks | Rejected | 2 | 4 | 2 / 4 | 2 and a chunk error |
| Dirty, one complete chunk and a partial tail | Rejected | 2 | 2 and a record error | 2 / 2 | 2 |
| Empty, initialized chunk | Rejected | 0 at decoder; current build accepts with signed zero-row receipt | 0 | 0 / 0 | 0 |
| Empty, unallocated slot | Rejected | 0 at decoder; current build accepts with signed zero-row receipt | 0 | 0 / 0 | 0 |
| Dirty, circular physical layout | Rejected by the mapped input path | 4 in physical order | 4 | 4 / 4 | 4 |

EvtxECmd reported the invalid file-header CRC while recovering records.
On the corrupt-chunk fixture it emitted records from both chunks.
The python-evtx count used chunk traversal and checked each CRC independently.
Its default traversal stopped at the stale header's declared count. With
inactive traversal on the corrupt fixture it reported one invalid chunk
and exposed all four records. The Rust comparison called
`records_json_value()` with `validate_checksums(true)`. The truncated tail
lay outside its complete-chunk count.

[EvtxECmd source](https://github.com/EricZimmerman/evtx/tree/2026.11.0).
[python-evtx source](https://github.com/williballenthin/python-evtx/blob/cab997af04b6caae68b306e5c2c40b3aa751454e/Evtx/Evtx.py).
[Rust evtx source](https://docs.rs/evtx/0.15.1/src/evtx/evtx_parser.rs.html).

## Mapping coverage and investigation

The corpus contains 40,000 events across 2,000 chunks in seven channels.
It covers Security 4624, 4625, 4634, 4648, 4672, 4688, 4720, 4768, 4769 and
4776, System 7045 and 7036, PowerShell 4104, Task Scheduler 106 and 200,
Sysmon 1, 3, 11 and 13, Directory Service 1644 and 2889 and DNS Server
256 through 258. Provider names and fields follow the relevant channel.
The corpus is balanced for testing and does not model event frequencies
in a production domain controller.

Use `python3 scripts/generate_evtx_dc_corpus.py <output> <mode>` to generate
each variant. Modes are `clean`, `dirty`, `dirty-stale` and `dirty-damaged`.

| Corpus | RC1 indexed | Local recovery build indexed | Local categorized | Local known outcome |
|---|---:|---:|---:|---:|
| Clean | 40,000 | 40,000 | 27,600 (69.00%) | 11,470 (28.68%) |
| Same events and dirty flag | 40,000 | 40,000 | 27,600 (69.00%) | 11,470 (28.68%) |
| Dirty and stale header CRCs | 0 | 40,000 | 27,600 (69.00%) | 11,470 (28.68%) |
| Dirty, partial Security tail and a corrupt Directory Service chunk, as one folder | 0 | 39,960 | 27,580 (69.02%) | 11,458 (28.67%) |

The local recovery build verified the signed chain and all seven originals
in each variant. The difference of 40 is known from the synthetic generator.
A damaged chunk alone does not establish how many records were lost.

For both intact corpora, rows with at least one observation by requested
kind were 27,600 host, 19,000 user, 7,000 process, 8,970 IP and 0 hash
observations. These totals count unique source-hash and record-index pairs
per kind. Unmapped channels contribute raw indexed records even when their
events lack a category and entity bindings. Unmapped channels and rejected
sources can drive coverage down sharply. The selected corpus cannot
attribute the reported 3% on a collection it does not represent.

`text-search` found `4624`, `CommandLine` and the literal
`echo synthetic`. It compared literal text and did not find the strings
`EventID 4624` or `command line`. The current `raw_records` representation
was a bounded JSON line from the indexed text, with named `System` and
`EventData` fields and a source hash and row index. ContentGuard could redact
an IP or part of a Windows SID as telephone-shaped text.

For the repository's synthetic Security fixture, the screened tool body for
record 5 was the following. The model transport encloses this body in the
turn-specific `UNTRUSTED` delimiters.

```text
source=f875ae57af64ddf809480b38257dcf1e76e8a544d7dc8664f44739a9fa0170d5#5 {"Event":{"EventData":{"CommandLine":"cmd.exe /c echo synthetic","IpAddress":"<PHONE_dd525a61>","IpPort":"49152","NewProcessId":"0x4d2","NewProcessName":"C:\\Windows\\System32\\cmd.exe","ParentProcessName":"C:\\Windows\\explorer.exe","ProcessId":"0x42","SubjectDomainName":"LAB","SubjectUserName":"operator","SubjectUserSid":"S-<PHONE_9fab1748>","TargetDomainName":"LAB","TargetUserName":"alice","TargetUserSid":"S-<PHONE_13fd13b4>"},"System":{"Channel":"Security","Computer":"synthetic-endpoint","EventID":"4688","EventRecordID":"6","Provider":{"#attributes":{"Name":"Microsoft-Windows-Security-Auditing"}}}}}
```

The proposed display would keep the citation, field meanings, values and
guards. Its exact layout and tests are for a later review.

```text
source=f875ae57af64ddf809480b38257dcf1e76e8a544d7dc8664f44739a9fa0170d5#5
System.Channel = Security
System.Computer = synthetic-endpoint
System.EventID = 4688
System.EventRecordID = 6
System.Provider.Name = Microsoft-Windows-Security-Auditing
EventData.CommandLine = cmd.exe /c echo synthetic
EventData.IpAddress = <PHONE_dd525a61>
EventData.IpPort = 49152
EventData.NewProcessId = 0x4d2
EventData.NewProcessName = C:\Windows\System32\cmd.exe
EventData.ParentProcessName = C:\Windows\explorer.exe
EventData.ProcessId = 0x42
EventData.SubjectDomainName = LAB
EventData.SubjectUserName = operator
EventData.SubjectUserSid = S-<PHONE_9fab1748>
EventData.TargetDomainName = LAB
EventData.TargetUserName = alice
EventData.TargetUserSid = S-<PHONE_13fd13b4>
```

The status bar's turn detections count signed ContentGuard
`InjectionDetected` entries. The initial model context includes confirmed
findings. There is no tool to list proposed Sigma findings in the model's
tool catalogue. An analyst can inspect them in the case.

## Follow-up options for review

- For v0.8.0, extend the local case context with a count of pending Sigma
  findings, based on the authenticated case state, and distinguish the
  ContentGuard counter from Sigma. Pending findings carry separate labels
  from analyst-confirmed findings.
- For v0.8.1, add a bounded, field-named presentation of the existing EVTX
  raw records and precise EventID and CommandLine field searches. Preserve
  hash and row citations and the existing ContentGuard and untrusted-text
  boundary. A separately approved read tool could expose proposed Sigma
  findings with their status and citations.
- For v0.9, measure and prioritize missing event bindings by source and
  provider. Task Scheduler and Directory Service are candidates. A mapping
  change requires approval and its own fixtures and identity checks.

## Ordering boundary

A circular file can place the oldest chunk after the newest physical slot.
The original helper follows the logical chunk order provided by the evtx
crate, while the mapping accumulator rejects decreasing physical offsets.
The recovery reader walks the source physically so offsets in custody are
stable. Timeline queries use event timestamps. A separate logical
record-number projection and duplicate policy need a worked case with two
different records claiming the same number before they can be used to
deduplicate evidence.
