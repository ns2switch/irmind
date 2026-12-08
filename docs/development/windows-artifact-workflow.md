# Processing Windows disk artifacts for IRMind

[Español](../es/development/windows-artifact-workflow.md)

Status. Proposed workflow for IRMind v0.8.2, checked against the released
decoders, mappings and upstream documentation. Execution of the external tools
is pending on a workstation with the required versions. The commands below use
example paths. IRMind ingests the exports as local evidence. The analyst runs
the external tools separately.

## Preserve the original and the derivation

1. Hash the original file or every image segment with SHA-256. Record names,
   lengths, segment order and acquisition identifier. Keep the acquisition
   read-only. For an image with its own verification records, also run the image
   reader's verification and preserve its report.
2. Extract into a separate directory on an isolated analysis workstation. For
   AD1, open the image as an evidence item in FTK Imager and choose **Export
   Files** for the selected evidence tree. For a raw or E01 image, use a
   read-only reader and preserve partition, volume and filesystem identifiers.
   Record the internal name and metadata alongside each extracted file's byte
   count and SHA-256. Do not follow links or open extracted executables. An AD1
   logical image covers the selected objects; whole-disk coverage requires a
   separate acquisition.
3. For each CSV or JSONL export, retain a derivation manifest with the input
   hashes and internal paths, tool version and binary hash, arguments, profile
   hash, time zone, exit status, warnings, output size and output SHA-256.
   Record any members the tool could not read. Sign the manifest externally
   with the organisation's custody procedure and retain it with the originals.
4. Ingest the derivative files into the case and compare the signed source hash
   with the output hash in the derivation manifest. A citation from IRMind
   resolves to a row of that export. To trace it further, identify the
   corresponding original artifact and native locator from the row and
   manifest. Examples are an NTFS file reference plus its sequence, or EVTX
   provider, channel and event record ID. IRMind authenticates the bytes it
   ingested. It does not attest that an external tool produced them faithfully.

[FTK Imager evidence and verification workflow](https://www.exterro.com/digital-forensics-software/ftk-imager)
· [FTK Imager user guide](https://d1kpmuwb7gvu1i.cloudfront.net/Imager/8.2/Exterro%20FTK%20Imager%208.2%20-%20User%20Guide%20.pdf)

## KAPE and EZTools

Use KAPE Targets to collect a read-only triage copy when an image is unavailable.
Use KAPE Modules on the copy, or run the tools below directly. Retain the exact
Target, Module and RECmd batch versions or hashes. Keep Registry transaction
logs with the hives. Use a separate output directory for each host and tool.

```powershell
RECmd.exe -d 'X:\triage\Registry' --bn 'C:\Tools\Reviewed.reb' --csv 'X:\derived\registry'
PECmd.exe -d 'X:\triage\Prefetch' --csv 'X:\derived\prefetch'
MFTECmd.exe -f 'X:\triage\$MFT' --csv 'X:\derived\mft'
LECmd.exe -d 'X:\triage\LNK' --csv 'X:\derived\links'
AmcacheParser.exe -f 'X:\triage\Amcache.hve' --csv 'X:\derived\amcache'
SrumECmd.exe -f 'X:\triage\SRUDB.dat' -r 'X:\triage\Registry\SOFTWARE' --csv 'X:\derived\srum'
EvtxECmd.exe -d 'X:\triage\EventLogs' --csv 'X:\derived\evtx'
```

Check each output against the exact header profile in the released EZTools
decoder. Import the raw EVTX separately if you need its native event mappings.
Avoid counting the same event twice when retaining both EVTX and CSV. CSV times
with no offset are interpreted as UTC by default. Check whether the producer
actually exported UTC before relying on those dates.

[KAPE Targets and Modules](https://github.com/EricZimmerman/KapeFiles)
· [EZTools releases and documentation](https://ericzimmerman.github.io/)
· [IRMind EZTools header profiles](https://github.com/ns2switch/irmind/blob/v0.8.2/crates/modules/parser-eztools/src/mapping.rs)

## plaso

Run plaso on an extracted triage tree or a supported read-only image. Record the
partition, timezone, parser selection and extraction warnings. Keep the
`.plaso` file and the command log as provenance. Ingest the JSON Lines export.

```sh
log2timeline.py --storage-file triage.plaso triage/
psort.py -o json_line -w triage.jsonl triage.plaso
irmind ingest CASE_ID triage.jsonl
```

Admission requires `parser`, `data_type` and an RFC 3339 `datetime` or
microsecond Unix `timestamp`. Inspect the output of the installed version.
An output name ending in `.jsonl` does not establish that the fields match.
For images containing multiple volumes, record the volume or partition selection
so the same analysis can be repeated.

[log2timeline command reference](https://plaso.readthedocs.io/en/latest/sources/user/Using-log2timeline.html)
· [psort command reference](https://plaso.readthedocs.io/en/latest/sources/user/Using-psort.html)
· [IRMind plaso detection](https://github.com/ns2switch/irmind/blob/v0.8.2/crates/modules/parser-plaso/src/mapping.rs)

## Current coverage and proposed semantic extensions

The current mappings preserve source fields and an exact row locator. Both
produce unclassified common events. EZTools projects selected host, user,
process, file and registry fields for the graph. plaso projects `hostname`,
`user`, `filename` and `source_short`, with `data_type` as the event label.
The renderer and a text match still expose retained fields that have no typed
mapping.

| Priority | Candidate family | Fields and useful tests |
|---|---|---|
| 1 | RECmd, MFTECmd and LECmd, then their plaso equivalents | Preserve hive/key/value and last write, NTFS record and sequence with attribute-specific timestamps, and link target/arguments/working directory. Use synthetic tests for deleted records, differing timestamp semantics, and links whose target is absent. |
| 2 | PECmd and plaso Prefetch | Project the executable, source path, run count and each reported run time. Check repetition and ordering with synthetic records. Keep execution candidates distinct from file presence. |
| 3 | Amcache and SRUM | Project inventory versus execution semantics, hash algorithm and completeness, application/user attribution and interval bytes. Compare a synthetic case in which total bytes and bytes sent differ. Treat inventory and byte counts as context for attribution. |
| 4 | EvtxECmd and plaso EVTX | Project provider, channel, Event ID/record ID and documented typed event data. Compare a synthetic export with the corresponding direct EVTX and deduplicate only on verified provenance. |

Use question-level tests that distinguish the presence of the artifact,
determinability from its contents, semantic projection and the tool's ability to
retrieve the supporting row. Record coverage and failure reasons for each
stage. Do not count format admission as answering a question.

[plaso mapping work #197](https://github.com/ns2switch/irmind/issues/197)
· [EZTools mapping work #198](https://github.com/ns2switch/irmind/issues/198)
· [released field projections](https://github.com/ns2switch/irmind/blob/v0.8.2/crates/modules/mapping-dfir/src/projection.rs)
