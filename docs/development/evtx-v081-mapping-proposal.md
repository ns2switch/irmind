# EVTX mapping candidates for v0.8.1

The nine reviewed selectors, the Security 4688 correction and the optional-field audit fixes are approved for v0.8.1. The next mapping batch and the operational label are approved for a separate follow-up patch.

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
| reference | total | 83,749 | 3,752 → 6,171 (4.48% → 7.37%) | 3,355 → 4,728 (4.01% → 5.65%) | 3,776 → 6,195 (4.51% → 7.40%) |
| reference | forensic | 11,249 | 3,752 → 6,171 (33.35% → 54.86%) | 3,355 → 4,728 (29.82% → 42.03%) | 3,752 → 6,171 (33.35% → 54.86%) |
| dc-real | total | 40,000 | 2,384 → 3,720 (6.0% → 9.3%) | 1,458 → 2,378 (3.6% → 5.9%) | 2,384 → 3,720 (6.0% → 9.3%) |
| dc-real | forensic | 5,400 | 2,384 → 3,720 (44.1% → 68.9%) | 1,458 → 2,378 (27.0% → 44.0%) | 2,384 → 3,720 (44.1% → 68.9%) |

The new operations identity handled 2,353 reference rows and 1,336 synthetic
rows. The corrected 4688 table recovered 63 more reference rows and had zero
effect on dc-real.
Source digest, record index, source offset and original searchable text
matched 83,749/83,749 and 40,000/40,000, respectively. The audit added one
classified 4648 and two classified 7045 rows. The 7045 rows also recovered
their known outcomes. The case and export formats remain 8 and V12.

### Security coverage in the reference case

The 15 highest-volume IDs are listed by count. The result columns show the
rc.2 baseline. The 4688 correction takes its three metrics from 2,058 to
2,121. The optional-field correction takes 4648 to 63 categorized rows
and 63 rows with entities. Its known-outcome count stays at zero.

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

## Security 4688 and 4648 review

Security 4688 has 2,121 reference rows from `Microsoft-Windows-Security-Auditing`.
All use event version 2 and a scalar EventID. The previous table categorized
2,058. Each of the remaining 63 had a valid recorded process ID and name,
plus an empty `Event.EventData.CommandLine`. Ten also had an empty
`Event.EventData.ParentProcessName`. Both are valid optional strings. A field
that was entirely absent already skipped projection. A present empty string
failed `EventText` validation and caused the old table to fall back to the
uncategorized original. The regression fixtures exercise both empty-string
shapes and preserve the original and its exact citation.

The corrected bundled 4688 table has a new declarative identity. Its updated
projection categorizes all 2,121 reference rows and supplies the same known
process-creation outcome and entity roles as the prior successful cases.
Reconstruct a historical case with the binary that supplies its exact signed
4688 identity. The signed formats stay at case 8 and export V12. Existing
case bytes are unaffected. The reference export was verified before the
optional-field audit. Repeat portable verification with the exact distribution
candidate. See [Microsoft 4688](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4688).

Security 4648 records an attempt with explicit credentials. Its
`authentication/info` rule deliberately keeps the logon outcome unknown,
including when the audit header has the success bit. Correlate a separate
session outcome before asserting that authentication succeeded. The reference
contains 63 rows, with 62 previously classified and zero with a known logon
outcome. An empty `TargetDomainName` previously prevented one row from mapping.
That row now retains its category and the available observations. The target
account name remains in the original evidence with its exact citation. [Microsoft 4648](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4648).

## Optional-field audit

The [per-definition inventory](vectors/v081-bundled-mapping-audit.json)
records which bundled tables needed a correction, the exact marker additions
by table, the recovered rows in both corpora and the before/after declaration
fingerprints. The regression test exercises each declaration's omission
bindings with synthetic input. EVTX fixtures also run the complete per-channel
projection with its real selector, role definitions and scope. Non-EVTX
definitions recovered zero rows in both EVTX corpora.

- Strict declarative tables use a closed list of omitted optional text. An
  empty value skips a binding before conversion. Windows identifiers also
  recognize the field-specific stand-ins `-`, `N/A` and `%%1793`. SID
  bindings omit `NULL SID` and `S-1-0-0`; 4688 omits the `0x0` creator
  process pointer. A reported zero used as an audit status remains a status.
- EVTX marks unavailable account and host scopes before projecting their
  dependent bindings. The original searchable fields, source offset and
  provenance remain exact. The operational mapper omits Windows placeholder
  identities without losing the event category or outcome.
- The ECS, OCSF and UDM native projections had the same failure or could
  create a placeholder entity. Their new regression fixtures exercise both
  typed and legacy searchable entities. DFIR, generic JSON and journald
  extraction also had paths that converted a placeholder into an index
  entity. Their fixtures check the original text, fallback and relations.
  The previous invalid-value tests
  still reject unrelated malformed addresses and incompatible types.
- Kubernetes, AKS, EKS and the GKE cluster projection already skip invalid
  optional derivations while retaining the authenticated row. The mandatory
  FDR provider process identity still requires the actual tenant, host and
  process identifier.

The signed release input inventory for rc.2 projects the following affected
native roots on each of its five destinations based on the changed production
input paths: Defender, DFIR, ECS (including Elastic ECS), email, GCP Audit,
Google Workspace, GuardDuty, journald compatibility, JSON compatibility,
Linux, macOS, OCSF and UDM. EVTX Operations adds its own new native root.
The other six previous native roots are outside the changed
input paths. Confirm this exact allow-list against the verified native manifest
artifacts of both distribution builds before publishing v0.8.1. The
CloudTrail and Cloud Audit Logs capture aliases also inherit the revised
declarative identities. The bundled Sigma source classes pin the revised
versions of their declarative mappers. Field bindings and signed Sigma
encodings stay unchanged. Case format 8 and export V12 still use the same
envelopes.

## Approved follow-up patch

The selectors and outcomes below are approved for the patch after v0.8.1.
Every proposed selector uses the exact channel, provider and ID. A valid
`Event.System.Computer` is the observing host. Missing optional fields omit
only the corresponding observation. Keep names and numeric IDs scoped to the
record or confirmed host/session as appropriate. Never treat a reported
PID as a cross-source process identity. A validated reported process ID is a
process subject scoped to its source record. A path alone remains contextual. `EventData` paths below are relative
to `Event.EventData` unless the complete path is shown.

The [synthetic follow-up fixtures](vectors/evtx-follow-up-fixtures.json) use
invented values and the repository's MIT OR Apache-2.0 license. They are proposal
vectors and are separate from CI. Validate allowed data types, missing/malformed
values and each exact selector before enabling a mapping. The [EVTX-ATTACK-SAMPLES
GPL-3.0 corpus](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES/blob/4ceed2f4706daf601c212a8f91c113dd85349a2c/LICENSE.GPL)
was used for local schema comparison. Use original synthetic fixtures in IRMind.

### 1. Security

Except for 1102, the Security selectors below use
`Microsoft-Windows-Security-Auditing`. `SubjectUserSid`, `SubjectUserName`,
`SubjectDomainName` and `SubjectLogonId` describe the actor where present.
Keep logon IDs as correlation context. Read a return code only from its
event-specific field and encoding. Zero denotes the operation's success
where documented. Use a documented failure code for failure and keep
unrecognized, absent or malformed codes unknown.

| ID | Source fields and roles | Result rule | Reference rows |
|---|---|---|---:|
| 5379 | Subject actor, `ClientProcessId` calling process. `TargetName`, `Type`, `ReadOperation` and `CountOfCredentialsReturned` describe the lookup. Keep the opaque target in the original unless its identity is established. | Numeric `ReturnCode` determines the read result. Credential retrieval conveys neither sign-in nor secret contents. | 188 |
| 4798 | Subject actor, `TargetSid`, `TargetUserName`, `TargetDomainName` target user. `CallerProcessId`, `CallerProcessName` calling process. | Success of the recorded enumeration. | 22 |
| 4799 | Same fields as 4798. The `Target*` fields describe a local group. A validated SID can identify a target resource. | Success of enumeration only. | 117 |
| 5058 | Subject actor, `ClientProcessId` when present. `KeyFilePath` target file, `KeyName`, `KeyType`, `ProviderName`, `AlgorithmName`, `Operation` describe the key-file operation. | Hexadecimal `ReturnCode` interpreted as KSP status. | 35 |
| 5059 | Subject actor and optional `ClientProcessId`. `KeyName`, `KeyType`, `ProviderName`, `AlgorithmName`, `Operation` describe the migration. Keep the name as contextual data until a key namespace is established. | Hexadecimal `ReturnCode` for key migration. | 29 |
| 5061 | Subject actor. `KeyName`, `KeyType`, `ProviderName`, `AlgorithmName` and `Operation` describe the cryptographic operation. | Hexadecimal `ReturnCode` for this operation. | 32 |
| 4647 | `TargetUserSid`, `TargetUserName`, `TargetDomainName` identify the initiating actor. `TargetLogonId` is session context. | Unknown for final logoff. This records initiation. | 8 |

The reference returned parseable status values for 5379 (12 zero, 176 nonzero),
5058 (32 zero, 3 nonzero), 5059 (29 zero), and 5061 (26 zero, 6 nonzero).
These are status classes, not an assertion that all nonzero values are failures.
[5379 field evidence](https://www.npa.go.jp/bureau/cyber/pdf/20250108_vscode.pdf#page=6) ·
[4798](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4798) ·
[4799](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4799) ·
[5058](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5058) ·
[Windows audit policy](https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration) ·
[5061 sample schema](https://www.ibm.com/docs/en/dsm?topic=mwsel-microsoft-windows-security-event-log-sample-event-messages) ·
[4647](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4647).

Among the requested DC IDs, these already have pinned mappings and
[repository fixtures](../../crates/testkit/fixtures/mapping-evtx/source/security.evtx).
`4625`, `4720`, `4722`, `4724`, `4728`, `4732`, `4756`, `4771`, `4776`,
and `4697`. In the reference, 4625 is 6/6 and 4776 is 9/9 categorized,
with outcomes and entities on all 15. The other eight are absent there.
These existing mappings add zero to either projected delta.

| Missing ID | Source fields and roles | Result rule | Reference rows |
|---|---|---|---:|
| 4723 | Subject actor and `TargetSid`, `TargetUserName`, `TargetDomainName` target account. | Exact Security audit success/failure bits for the password-change attempt. | 0 |
| 4725, 4726 | Same actor and target fields. | Success of the recorded disable or deletion respectively. | 0 each |
| 4740 | Same actor and target account. For version 0, the XML field `TargetDomainName` is labeled Caller Computer Name by the event template. Read it as reported source-host context when valid. Never use it to qualify the target user domain. | Success of the recorded lockout state. No authentication result inferred. | 0 |
| 4662 | Subject actor, exact `ObjectName` target resource when interpretable. Keep `ObjectServer`, `ObjectType`, `OperationType`, `AccessMask`, `AccessList` and `Properties` as evidence. | Audit success/failure bits for this access. An operation on a directory object alone provides no replication or credential-access conclusion. | 6 |
| 5136, 5137, 5141 | Subject actor, `ObjectGUID` target resource in `DSName` scope. Keep `ObjectDN`, `ObjectClass`, `OpCorrelationID` and the applicable attribute change fields in the original. | Success for the recorded modification, creation or deletion respectively. | 0 each |
| 1102 | `Microsoft-Windows-Eventlog` in Security. Actor fields under `Event.UserData.LogFileCleared` name the clearing account. | Success of the recorded log clearance. | 2 |
| 4698, 4699, 4700, 4701, 4702 | Subject actor. `TaskName` is the task target in host scope. Keep `TaskContent` or `TaskContentNew` where supplied, as opaque text. | Incrementally record task creation, deletion, enable, disable or update. Each event records that specific configuration change. | 0 each |

Use Security 4662 and 5136/5137/5141 for directory object activity. Keep
directory-service replication separate. Generic `System` log clearance 104
also remains separate from Security 1102.
[Security policy](https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration) ·
[4740](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4740) ·
[4662](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4662) ·
[5136](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5136) ·
[1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102) ·
[Task audit events](https://learn.microsoft.com/windows/security/threat-protection/auditing/audit-other-object-access-events) ·
[4702](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4702).

### 2. TerminalServices and WinRM

| Exact family and IDs | Source fields and roles | Result rule | Reference rows |
|---|---|---|---:|
| TerminalServices LocalSessionManager Operational 21, 22, 23, 24, 25 | `Event.UserData.EventXML.User` actor for the recorded session event, `SessionID` related session in host scope. `Address` is a source IP only when parsed. `LOCAL` stays in the original and 23 can omit Address. | 21, 23 and 25 record successful logon, logoff and reconnection at the session level. 22 and 24 retain unknown for shell notification and disconnect. | 35, 35, 32, 12, 0 |
| TerminalServices RemoteConnectionManager Operational 1149 | `Event.UserData.EventXML.Param1` actor, `Param2` account domain, `Param3` validated source IP. No LocalSessionManager session ID supplied. | Success for the recorded remote connection authentication stage. Correlate 21 or the relevant Security event for a session logon. | 0 |
| WinRM Operational 132, 142, 145, 161 | `operationName` operation context. 142 has `errorCode`, 145 may have `resourceUri`, and 161 has `authFailureMessage` as original text. Observer is the only asserted identity for these forms. | Unknown for 132/145. Interpret a documented operation status for 142. 161 records authentication failure. | 8, 2, 10, 2 |
| WinRM Operational 91, 169, 193 | Verified 169 fields are `username` actor and `authenticationMechanism` context. Keep 91/193 observer plus original context until their named event payloads have been validated. | 169 records WinRM authentication success. 91/193 retain unknown for shell creation in progress or a user request. | 0 each |

The pinned local public corpus contains 1149 and WinRM 91/169/193. It confirms
the two named properties for 169. Use synthetic LocalSessionManager 21–25
fixtures including a console address and absent address.
[RDP session evidence](https://media.defense.gov/2024/Feb/07/2003389935/-1/-1/0/CSA-PRC-COMPROMISE-US-CRITICAL-INFRASTRUCTURE.PDF#page=18) ·
[JPCERT WinRM observations](https://jpcertcc.github.io/ToolAnalysisResultSheet/details/WinRS.htm).

### 3. Directory Service and Defender

| Exact family and IDs | Source fields and roles | Result rule | Reference rows |
|---|---|---|---:|
| Directory Service / `Microsoft-Windows-ActiveDirectory_DomainService` 2087 | `Event.System.Computer` observes the replication issue. Keep `Event.EventData.Data.#text` insertion array intact. Leave peer or topology roles absent until the version-specific positions are authenticated by a fixture. | Failure of replication due to name lookup as reported by 2087. | 1 |
| Windows Defender Operational 1116 | `Detection ID`, `Threat ID`, `Threat Name`, `Severity ID` detection context. `Process Name`, `Path`, `Detection User` are related context and do not by themselves establish the initiating actor. Only a validated single direct file path becomes a file target. | Unknown for prevention or remediation. This records a detection. | 6 |
| Windows Defender Operational 1117 | Correlate `Detection ID` and keep `Action ID`, `Post Clean Status`, `Error Code`, `Remediation User`. Treat the named account as operator context, subject to template confirmation. | Success or failure only when the documented action and its status establish it. Default unknown for contradictory fields, no-action or unresolved action IDs. | 6 |
| Windows Defender Operational 5001, 5007 | Observer only. Keep `Product Name` and `Product Version`, and `Old Value`/`New Value` when present. | Success of the recorded disabled state or configuration change respectively. Neither infers an actor. | 1, 87 |

Security 5136/5137/5141 above cover object modifications. A replication
error does not demonstrate a directory object change. Public local samples
cover 1116 and 1117. Use original fixtures for 2087, 5001 and 5007.
[Microsoft replication 2087](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/active-directory-replication-event-id-2087) ·
[Microsoft Defender event semantics](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus).

### 4. Sysmon hashes, WMI-Activity and Bits-Client

| Exact family and IDs | Source fields and roles | Result rule | Reference rows |
|---|---|---|---:|
| Sysmon Operational 1, 6, 7 | `Hashes` contains bounded algorithm/value pairs. Validate and deduplicate MD5, SHA-1 and SHA-256 separately. Bind them to `Image` for process creation, or `ImageLoaded` for a driver or DLL. Preserve unsupported algorithms in the original. | Existing categories and results remain. Only add an entity when a valid hash supplies an observation. | 0 each |
| WMI-Activity Operational 5857 | `Event.UserData.Operation_StartedOperational` with `ProviderName`, `Code`, `HostProcess`, `ProcessID`, `ProviderPath`. Observing host and subject provider process. | Documented provider start status. | 59 |
| WMI-Activity Operational 5858 | `Event.UserData.Operation_ClientFailure` with `ClientMachine`, `User`, `ClientProcessId`, `Operation`, `ResultCode`. Reported source host, actor and scoped subject process. | Documented client operation failure. Distinguish cancellation when identifiable. | 76 |
| WMI-Activity Operational 5859, 5860 | `Event.UserData.Operation_EssStarted` or `Operation_TemporaryEssStarted`. `NamespaceName`, `Query`, `Processid`, `User`, optional `ClientMachine` on 5860. Actor and scoped subject process. | Unknown for end-to-end subscription effects. Record ESS start or temporary consumer context. | 5 each |
| WMI-Activity Operational 5861 | `Event.UserData.Operation_ESStoConsumerBinding` with `Namespace`, `ESS` and `CONSUMER`. Preserve named filter and consumer as context with observing host. | Unknown for execution or delivery. Record the observed binding. | 5 |
| Bits-Client Operational 3, 4, 5 | `jobId`, `jobOwner`, `jobTitle`, optional `processId` and `processPath` in 3 and payload counts in 4/5. Job target in host scope. Preserve the owner as reported context and the validated process ID as a scoped process subject. | Success of recorded creation or completion in 3/4. Unknown in 5 for job cancellation effects. | 16, 13, 1 |
| Bits-Client Operational 59, 60, 61 | `Id`, `transferId`, `name`, `url`, `bytesTransferred` and `hr` where supplied. Transfer and file target. The URL is context and can supply a related domain without inferring traffic direction. | 59 begins a transfer with unknown outcome. 60/61 use the documented result for this transfer, independent of job completion. | 13, 13, 0 |
| Bits-Client Operational 209, 310 | 209 has `jobId`, `jobName`, `isRoaming`. 310 has `ErrorCode`. Keep observing host and reported job context when available. | Unknown for job completion. Preserve the error code literally and leave interpretation to a reviewed status table. | 0, 3 |

The public corpus confirms field shapes for Sysmon 1/6/7 and BITS
3/4/5/59/60/61/209/310. Existing synthetic Sysmon coverage includes event 1.
Use original WMI fixtures for each nested template. BITS 306 remains outside
the proposal because the reviewed samples expose no named payload fields.
[Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) ·
[Microsoft WMI 5858](https://learn.microsoft.com/en-us/troubleshoot/windows-client/system-management-components/wmi-activity-event-5858-logged-with-resultcode-0x80041032) ·
[BSI Windows logging validation](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Cyber-Security/SiSyPHuS/AP10/Logging_Configuration_Guideline.pdf?__blob=publicationFile&v=5#page=87).

### Effect on the two metrics

Every candidate above is in the fixed forensic cohort. Except for Sysmon hash
enrichment, its per-event count is the ceiling on added categorical and entity
coverage for both metrics. Events with an unknown result contribute zero to
the known-outcome count. When a rule reads status, only rows with a supported
status contribute. Divide each increase by 83,749 for total coverage and by
11,249 for forensic coverage. The candidate effect on already classified rows
must be checked separately. No candidate selector matches the current `dc-real`
profile's event IDs and providers. The synthetic denominator and current
coverage therefore stay the same. Add a separate synthetic test set with the
new fixtures to measure new coverage without shifting the baseline.

| Proposed group | Maximum extra categorized | Total ceiling change | Forensic ceiling change |
|---|---:|---:|---:|
| Security seven reference gaps | 431 | +0.51 pp | +3.83 pp |
| Remaining requested DC IDs | 8 | +0.01 pp | +0.07 pp |
| TerminalServices | 114 | +0.14 pp | +1.01 pp |
| WinRM | 22 | +0.03 pp | +0.20 pp |
| Directory Service 2087 | 1 | <+0.01 pp | +0.01 pp |
| Defender | 100 | +0.12 pp | +0.89 pp |
| Sysmon hash enrichment | 0 | 0 pp | 0 pp |
| WMI-Activity | 150 | +0.18 pp | +1.33 pp |
| Bits-Client | 59 | +0.07 pp | +0.52 pp |

The 885-row categorical ceiling would take the reference from 6,171 to 7,056
categorized rows, or from 7.37% to 8.42% total and from 54.86% to 62.73%
forensic. These are selection counts and upper bounds. The proposal does not
measure outcomes or entity projection that has not been implemented.

## Approved operational label for the follow-up patch

Label only `Microsoft-Windows-SystemDataArchiver/Diagnostic` from
`Microsoft-Windows-SystemDataArchiver`, event IDs 2049 and 2050, as
diagnostic or operational in the first implementation. Derive the label from
the authenticated original selector at presentation time. Rows stay in the
same search, citation and total-coverage paths. The model receives an
informational annotation, with no filter or suppression. The proposed
[synthetic fixtures](vectors/evtx-follow-up-fixtures.json) cover both selected IDs and adjacent ID 2051 as a negative case. Search and citation
results must remain equal with the label on and off. No signed record,
mapping category, or denominator changes. The original rc.2 count is 34,073
of 79,997 uncategorized rows (42.6%). After v0.8.1 it is 34,073 of 77,578 (43.9%). The fixed forensic cohort
already excludes these IDs. Review the selectors of StorPort, Kernel-IO and
Shell-Core separately. The label ships with the approved follow-up mappings
in its own patch after v0.8.1, independently of PCAP.


## Follow-up patch measurements

The second EVTX patch uses the approved selectors for Security,
TerminalServices, WinRM, Directory Service, Windows Defender,
Sysmon hashes, WMI-Activity and Bits-Client. The fixtures exercise the
exact channel, provider and ID, check the projected outcome and preserve
the input row and citation. The Windows Defender 1117 result stays
unknown. Microsoft documents the action semantics and HRESULT, but the
numeric action and post-clean status in this XML have no validated crosswalk
in this patch. Detection ID and other action fields stay available in the
original. [Microsoft Defender event semantics](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus#event-id-1117).

| Cohort | Scope | Rows | Categorized before → after | Known outcome before → after | Entities before → after |
|---|---|---:|---:|---:|---:|
| Reference | Total | 83,749 | 6,171 → 7,056 | 4,728 → 5,496 | 6,195 → 7,080 |
| Reference | Forensic | 11,249 | 6,171 → 7,056 | 4,728 → 5,496 | 6,171 → 7,056 |
| dc-real | Total | 40,000 | 3,720 → 3,720 | 2,378 → 2,378 | 3,720 → 3,720 |
| dc-real | Forensic | 5,400 | 3,720 → 3,720 | 2,378 → 2,378 | 3,720 → 3,720 |

The reference gains 885 categorized rows and 768 known outcomes. Category
coverage increases from 7.37% to 8.42% total and from 54.86% to 62.73%
forensic. All 83,749 and 40,000 source hashes, row indices, offsets and
original searchable texts match between arms. The reference and profile
use the same input sets as for v0.8.1. The profile lacks these selectors
by construction. The event-specific fixtures independently exercise them.

The operational label derives from the authenticated EVTX source and the
exact SystemDataArchiver Diagnostic selector for 2049 or 2050 during
presentation. It appears on indexed record excerpts and the graph summary
reports its count. The reference contains 34,073 such rows. The total
denominator, the forensic cohort, search results and citation coordinates
are unchanged. The label is presentation metadata.

The follow-up mapper and Sysmon hash enrichment have new mapping identities.
The EVTX Operations mapper shares this native crate and its implementation
identity therefore also changes. Case format 8 and export V12 retain their
signed envelopes and no new audit kind or dependency is required.
