# Proposed citation-support relationships

Each relationship operates on authenticated coordinates already permitted by
the case. A value that is missing, ambiguous or beyond the inspection limit
leads to “not checkable”. A clear contradiction in a checkable row leads to
“unsupported”. These examples are synthetic. Implement the relationships
after review. They use the existing citation-review section.

| Relationship | Positive vector | Negative vector |
| --- | --- | --- |
| Security 4698 scheduled task creation | Security-Auditing 4698 with `TaskName=ExampleBackup` and one XML `Exec` containing `Command=example.exe` and `Arguments=--version` supports “Task ExampleBackup was registered with example.exe --version.” | A command and arguments from different `Exec` nodes cannot be combined. XML remains inert, and registration does not establish execution. |
| Defender Operational 1116 detection | 1116 with `Detection ID` and `Threat Name=Trojan:Win32/Synthetic.A` supports detection of that name under that ID. A claim about a file also requires an unambiguous `Path` entry in that row. | The same name with a different detection ID cannot support the cited detection. A 1116 row cannot support quarantine, deletion or execution. |
| Defender Operational 1117 action | 1117 with the same `Detection ID`, `Threat Name`, `Action Name=Quarantine` and an explicit success status supports that action. A claim linking 1116 and 1117 needs both coordinates and the same detection ID and host. | An `Allow` action, an error status or a different detection ID cannot support successful quarantine. |
| Security 4624 successful logon | Security-Auditing 4624 with `TargetUserName=example-user`, `LogonType=3`, `IpAddress=192.0.2.10` and matching `SystemTime` supports that account, network logon type, IP and time together. | A match only in `SubjectUserName`, or an absent IP, cannot support the corresponding target-account or remote-IP claim. |
| Linux SSH authentication | One `sshd` row with `Accepted password for example-user from 192.0.2.10` at `2026-01-02T03:04:05+02:00` supports password authentication for that exact account at `01:04:05Z`. The time must match the authenticated row. | `Failed password`, `Accepted publickey`, an account differing by case or an inferred timestamp cannot support that claim. An SSH login alone cannot establish account creation. |
