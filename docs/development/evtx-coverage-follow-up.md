# EVTX coverage and detection labels

Status: proposed for review. The case and export formats stay at 8 and V12.

## Synthetic domain controller corpus

The generator and fixtures in the EVTX recovery work produce the following
counts for both the clean and dirty 40,000-event corpora. Each entity column
counts rows with at least one authenticated observation of that kind. The
synthetic mix is balanced for coverage testing.

| Channel | Rows | Categorized | Known outcome | Host | User | Process | IP | File hash |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Security | 10,000 | 10,000 | 6,000 | 10,000 | 10,000 | 1,000 | 5,000 | 0 |
| System | 6,000 | 3,000 | 3,000 | 3,000 | 3,000 | 0 | 0 | 0 |
| PowerShell Operational | 4,800 | 4,800 | 0 | 4,800 | 0 | 0 | 0 | 0 |
| Sysmon Operational | 6,000 | 6,000 | 0 | 6,000 | 6,000 | 6,000 | 1,500 | 0 |
| Task Scheduler Operational | 4,800 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Directory Service | 4,600 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| DNS Server Analytical | 3,800 | 3,800 | 2,470 | 3,800 | 0 | 0 | 2,470 | 0 |
| Total | 40,000 | 27,600 | 11,470 | 27,600 | 19,000 | 7,000 | 8,970 | 0 |

All 40,000 events remain searchable through their indexed fields. Categories
and entities depend on semantic mappings for the channel and provider. An
unclassified indexed event can still support a citation. In a separate
damaged corpus of the same size, one corrupt Directory Service chunk and a
partial Security tail leave 39,960 records. The remaining records retain their
existing mappings and source offsets.

## Proposed changes for v0.8.0

- Show the per-turn injection counter with the label **ContentGuard alerts**.
  The counter records instruction-shaped content and the handling applied to
  it. Keep the existing status segment identifier and signed audit entries.
- Give the model bounded counts for signed Sigma runs and pending Sigma
  findings, and a separate count for current ContentGuard warnings. Treat
  Sigma proposals as unconfirmed and require citation resolution for evidence
  claims. Keep the existing tool catalogue, egress policy and report
  confirmation requirements.
- Explain how to check the original files after export in the case guide.

## Proposed mapping review for v0.8.1

Scope the first mapping proposal to Service Control Manager 7036 in System
and Task Scheduler Operational 106 and 200. The existing System table
categorizes 7045, which accounts for half of the System rows in this corpus.
Treat 7036 as an observed service state change. Treat 106 as task registration
and 200 as an action start. Establish the exact source fields and entity roles
with fixtures for each event. The current generator uses shared synthetic
fields for the two System event IDs, so it only measures coverage. Add
event-specific fixtures before proposing the bindings. Keep the outcome
unknown where the event does not establish one.

The Sysmon generator includes a SHA-256 in the original `Hashes` field on
event 1. The existing mapping leaves it available in the original and the
corpus has zero mapped file hash observations. Treat hash extraction, Directory
Service and additional Windows channels as separate proposals. Measure
coverage on the same corpus and report counts by channel and event ID before
and after each mapping change. Preserve exact source and row citations.
