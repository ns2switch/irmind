# EVTX mapping candidates for v0.8.1

Status: proposed for review. The branch adds synthetic inputs and a channel-weighted test profile.

## Scope

Prioritize service state changes, firewall rule changes, and task registration and
execution. Rank coverage using the measured distribution of uncategorized rows.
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
7045 table and existing event bindings can retain their identities. Review the
new mapping identities and reconstruction behavior before implementing.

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
