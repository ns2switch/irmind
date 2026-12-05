# EVTX mapping candidates for v0.8.1

The nine reviewed selectors are approved for v0.8.1. The other mappings and operational labels remain proposals.

## Scope

Prioritize service state changes, firewall rule changes, and task registration and
execution. Track total and forensic coverage independently. Prioritize events by investigation value.
The most frequent channels contain infrastructure diagnostics with limited evidence
of investigation value. Their event counts provide an upper bound on categorical
coverage. Defer SystemDataArchiver, Shell-Core, Kernel-IO and Storage-StorPort
until their events can be interpreted. Treat Winlogon subscriber notifications
and GroupPolicy informational events as a separate review, with no inferred
logon or policy outcome. Keep the highest-volume diagnostic families for separate schema review
and report their volume separately from investigation coverage. In the reference
distribution, SystemDataArchiver 2049 and 2050 expose only
`Event.EventData.LogString` after the event header. Shell-Core AppDefaults
62443 exposes only `Event.EventData.Info`. Both values remain searchable as
original text and warrant separate schema work before assigning semantics.
The reference case has no Sysmon rows, so Sysmon hash extraction remains a
separate proposal.

Match each event on the exact channel, provider, and event ID. The common host
binding for every proposed event is `Event.System.Computer` → `host.name` with
the `observer` entity role and the existing host scope. Empty values and
kind-mismatched values omit the corresponding binding. Keep exact source and
record locators and retain all source fields in the indexed original.

| Channel and provider | ID | Proposed classification | Source fields and entity roles | Outcome |
|---|---:|---|---|---|
| System / Service Control Manager | 7036 | Configuration change | `Event.EventData.param1` is the service name and `param2` is the observed state. Keep them as named original fields with `Binary` retained as opaque text. Host observer only. | Unknown. A state transition cannot establish whether a request succeeded. |
| Windows Firewall With Advanced Security / matching provider | 2004 | Configuration creation | `Event.EventData.RuleId` and `RuleName` → `rule.id` and `rule.name`. A validated SID in `ModifyingUser` → `user.id`, actor scoped to the source record. `ModifyingApplication` → `process.executable` as context. | Success for the recorded rule creation. |
| Same firewall selector | 2005 | Configuration change | Same bindings as 2004. Keep `ApplicationPath`, `Action`, `Active`, and the other rule parameters in the original. | Success for the recorded rule modification. |
| Same firewall selector | 2006 | Configuration deletion | Same rule and actor bindings. The original fixture has neither an application target nor a rule action field. | Success for the recorded rule deletion. |
| TaskScheduler/Operational / Microsoft-Windows-TaskScheduler | 106 | Configuration creation | Require `Event.EventData.#attributes.Name = TaskRegisteredEvent`. `Event.EventData.UserContext` → `user.name`, actor scoped to the source record. Retain `TaskName` as an original field. | Success for registration only. |
| Same Task Scheduler selector | 140 | Configuration change | Require `Event.EventData.#attributes.Name = TaskUpdated`. Bind `UserName` as actor with the same scope. Retain `TaskName`. | Success for update only. |
| Same Task Scheduler selector | 141 | Configuration deletion | Require `Event.EventData.#attributes.Name = TaskDeleted`. Bind `UserName` as actor with the same scope. Retain `TaskName`. | Success for deletion only. |
| Same Task Scheduler selector | 200 | Configuration activity start | Require `Event.EventData.#attributes.Name = ActionStart`. `TaskName`, `ActionName`, `TaskInstanceId` and `EnginePID` remain available in the original. Host observer only. | Unknown. |
| Same Task Scheduler selector | 201 | Configuration activity end | Require `Event.EventData.#attributes.Name = ActionSuccess`. Retain the same fields as 200 and numeric `ResultCode`. Host observer only. | Success for the action when the result code is the integer zero. Preserve nonzero, missing and malformed codes with unknown outcome until their meaning is established. |

The full firewall channel is `Microsoft-Windows-Windows Firewall With Advanced
Security/Firewall` and its provider is `Microsoft-Windows-Windows Firewall With
Advanced Security`. The full scheduled-task channel is
`Microsoft-Windows-TaskScheduler/Operational`.

An actor application path identifies a recorded image name. It carries no process
identity or process lifetime. The firewall rule action describes configured policy
and carries no traffic outcome. For tasks, the engine PID identifies the
scheduler engine. The action name can represent an executable or a handler.
Keep the task instance identifier in the original and the existing process
identity rules unchanged. Use separate selectors for the new event IDs so the
7045 table and existing event bindings can retain their identities. The nine selectors share the new native identity mapping-evtx-operations. Existing definitions retain their identities.

Microsoft documents 7036 as an observed service state transition. The German
Federal Office for Information Security documents the meanings of 2004, 2005
and 2006 from the firewall provider messages. Windows Task Scheduler documents
the engine PID and result APIs. The proposed Task Scheduler bindings use the
event-specific field shapes, including the `ActionSuccess` variant with a
nonzero result code. [Microsoft DC troubleshooting](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/virtual-dc/virtualized-domain-controller-troubleshooting), [BSI logging configuration guideline](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Cyber-Security/SiSyPHuS/AP10/Logging_Configuration_Guideline.pdf?__blob=publicationFile&v=5#page=92), [Windows Task Scheduler API](https://learn.microsoft.com/en-us/windows/win32/api/_taskschd/).

## Synthetic inputs and coverage profile

[Candidate events](../../crates/testkit/fixtures/parser-evtx/proposed-v081/candidate-events.json)
contain one decoded fixture for each selector and separate zero and nonzero
201 variants. All values are synthetic. They retain the distinctions between
named event data, numeric flags, opaque binary text and Task Scheduler's
`EventData.#attributes.Name`. For implementation, check channel/provider
mismatches, a mismatched task template, invalid SIDs, a missing result, and a
result with the wrong scalar type. Ensure every row remains available in the
original and that the field bindings and outcomes survive sealing and
reconstruction.

Run the [fixture generator](../../scripts/generate_evtx_dc_corpus.py) in
`dirty-stale` mode with the `dc-real` profile selected.

The profile uses 40,000 synthetic rows spread across 105 channels with integer
basis-point weights. It retains low-volume channels and synthesizes event IDs
and payloads within each channel. These weights describe the reference mix by
channel. Coverage at individual event IDs comes from the separate aggregate
measurement. The balanced profile remains the default and preserves its bytes.

## Fixed coverage cohorts

Total coverage uses every accepted EVTX record. Forensic coverage uses the
following fixed channel, provider and ID selectors. For each denominator,
count records with a category, a known outcome, and at least one authenticated
entity observation independently. A record counts at most once per metric.

| Channel | Event scope |
|---|---|
| Security | All IDs |
| System | SCM 7036/7045, Kernel-Power 41, Kernel-General 12/13, User32 1074, EventLog 6005/6006/6008, Microsoft-Windows-Eventlog 104 |
| Task Scheduler Operational, WinRM Operational/Analytic | All IDs |
| Windows PowerShell and PowerShell Operational | 400, 403, 600, 4103, 4104 |
| TerminalServices LocalSessionManager Operational | 21, 22, 23, 24, 25 |
| TerminalServices RemoteConnectionManager Operational | 1149 |
| RemoteDesktopServices RdpCoreTS Operational/Admin | All IDs |
| Windows Defender Operational | 1116, 1117, 5001, 5007 |
| Windows Firewall With Advanced Security Firewall | 2004–2006, 2033 |
| Sysmon Operational, Directory Service | All IDs |
| DNS Server, DNS Server Audit/Analytical | All IDs |
| Group Policy, Bits-Client, WMI-Activity Operational | All IDs |

The selector is fixed between the reference before/after runs and the
synthetic dc-real before/after runs. The synthetic profile reproduces channel
weights and provides deliberately constructed event-level coverage. It does
not estimate real event-ID frequencies. Coverage reports contain aggregate
channel/provider/ID counts only.

## Measured coverage

The reference case and the dc-real profile
were decoded locally using the same isolated helper and authenticated source
coordinates in both arms. The reference contains 671/671 accepted files.
The synthetic profile contains 105/105 accepted files. Both runs had zero
failed files and zero rejected records.

| Corpus | Scope | Accepted | Categorized | Known outcome | Rows with entities |
|---|---|---:|---|---|---|
| reference | total | 83,749 | 3,752 → 6,105 (4.5% → 7.3%) | 3,355 → 4,663 (4.0% → 5.6%) | 3,776 → 6,129 (4.5% → 7.3%) |
| reference | forensic | 11,249 | 3,752 → 6,105 (33.4% → 54.3%) | 3,355 → 4,663 (29.8% → 41.5%) | 3,752 → 6,105 (33.4% → 54.3%) |
| dc-real | total | 40,000 | 2,384 → 3,720 (6.0% → 9.3%) | 1,458 → 2,378 (3.6% → 5.9%) | 2,384 → 3,720 (6.0% → 9.3%) |
| dc-real | forensic | 5,400 | 2,384 → 3,720 (44.1% → 68.9%) | 1,458 → 2,378 (27.0% → 44.0%) | 2,384 → 3,720 (44.1% → 68.9%) |

The new identity handled 2,353 reference rows and 1,336 synthetic rows.
Source digest, record index, source offset and original searchable text
matched 83,749/83,749 and 40,000/40,000, respectively. All other rows
retained their previous identity and mapping output. The case and export
formats remain 8 and V12.

### Security coverage in the reference case

The 15 highest-volume IDs are listed by count. The v0.8.1 changes do not
alter any of these counts.

| Event ID | Records | Categorized | Known outcome | Rows with entities |
|---|---:|---:|---:|---:|
| 4688 | 2121 | 2058 | 2058 | 2058 |
| 4624 | 518 | 518 | 518 | 518 |
| 4672 | 427 | 427 | 427 | 427 |
| 4634 | 224 | 224 | 224 | 224 |
| 5379 | 188 | 0 | 0 | 0 |
| 4799 | 117 | 0 | 0 | 0 |
| 4769 | 74 | 74 | 74 | 74 |
| 4648 | 63 | 62 | 0 | 62 |
| 5058 | 35 | 0 | 0 | 0 |
| 5061 | 32 | 0 | 0 | 0 |
| 4768 | 29 | 29 | 29 | 29 |
| 5059 | 29 | 0 | 0 | 0 |
| 4798 | 22 | 0 | 0 | 0 |
| 4776 | 9 | 9 | 9 | 9 |
| 4647 | 8 | 0 | 0 | 0 |

## Proposed follow-up by forensic value

1. **TerminalServices.** Link remote authentication at RemoteConnectionManager
   1149 to session creation, disconnection and reconnection in
   LocalSessionManager 21–25. Preserve distinct account and client roles.
   The public corpus contains 1149. LocalSessionManager 21–25 still needs
   a reviewed sample or a synthetic fixture.
2. **WinRM.** Identify remote management activity and retain the reported
   connection context. Public samples contain 91, 169 and 193. Establish
   separate rules when the provider supplies an outcome.
3. **Directory Service.** Prioritize object changes and consequential
   replication events for DC investigations. Track Security directory audit
   records separately from Directory Service database and replication events.
   No Directory Service rows occurred in the public corpus. A synthetic
   1644/2889 profile exists. Object change and replication fixtures are pending.
4. **Defender.** Keep detection 1116 and remediation 1117 distinct. Treat
   5001 and 5007 as configuration or state evidence. The public corpus
   contains 1116/1117. The remaining two need reviewed fixtures.
5. **Sysmon hashes.** Parse validated individual algorithm/value pairs from
   supported Hashes fields and attach them to the reported file or image.
   The synthetic DC generator already emits SHA-256 on Event 1. Public
   Sysmon samples include 1, 6 and 7 for field-shape review.
6. **WMI-Activity.** Distinguish client activity and permanent consumer
   evidence. No WMI-Activity rows occurred in the public corpus. Validate
   against synthetic fixtures or a controlled capture.
7. **Bits-Client.** Correlate bounded job identifiers and transfer activity
   without inferring completion from creation. Public samples cover 3,
   4, 5, 59–61, 209, 306 and 310.
8. **PowerShell verification.** Operational 4103 and 4104 are already mapped
   and have repository fixtures. The public corpus contains 4104. Preserve
   these mappings and review the classic lifecycle events separately.

Public availability was checked against a local copy of
[EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES), with
278/278 files decoded. Existing PowerShell fixtures are in
[the synthetic PowerShell EVTX fixture](../../crates/testkit/fixtures/mapping-evtx/source/powershell.evtx).

## Operational noise proposal

Introduce a separate presentation and metrics label for verified operational
and diagnostic event families. Start with SystemDataArchiver 2049/2050.
Review StorPort, Kernel-IO and Shell-Core by provider and event ID before
assigning the label. Keep these records in the total denominator and in every
existing index, search and citation path. The label alone gives the model
and reports an explicit operational count. Neither metric moves when it is
introduced. Reporting it as a new semantic category would inflate total
coverage and leave forensic coverage unchanged, which is why the proposal
keeps it separate.

The two SystemDataArchiver IDs account for 34,073 of 79,997 uncategorized
reference rows (42.6%). The fixed forensic scope already excludes them.
