# Windows common fields

The Windows projection uses `irmind-common-event-v2`. V1 retains its
field codes and encodings. Both versions use the same event model and
the existing Parquet columns. Case format 11 admits V2. Case format 10
remains reserved for batch acquisition.

| Windows data | Common field | Interpretation |
| --- | --- | --- |
| `System.EventID` | `event.code` | Native event code. The channel and provider qualify it. [ECS event fields](https://www.elastic.co/docs/reference/ecs/ecs-event) |
| `System.Provider.Name` | `event.provider` | Subsystem that emitted the record. [ECS event fields](https://www.elastic.co/docs/reference/ecs/ecs-event) |
| `System.Channel` | `winlog.channel` | Channel that contains the record. [Winlogbeat fields](https://www.elastic.co/docs/reference/beats/winlogbeat/exported-fields-winlog) |
| `EventData.LogonType` | `winlog.logon.type` | Documented type name. The original retains the numeric code. [Winlogbeat Security fields](https://www.elastic.co/docs/reference/beats/winlogbeat/exported-fields-security) |
| Security logon ID | `winlog.logon.id` | Windows logon session identifier (LUID). Its observation is scoped to the host. A missing host leaves the identifier unlinked. [Microsoft event 4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624) · [Winlogbeat Security fields](https://www.elastic.co/docs/reference/beats/winlogbeat/exported-fields-security) |
| Terminal Services session number | `irmind.session.id` | Reuses the common session identifier for the host-scoped Terminal Services session. Windows logon LUIDs use a separate field because the two identifiers have different meanings. [Microsoft event 4778](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4778) |
| `EventData.ServiceName` | `winlog.event_data.ServiceName` | Affected service. The event provider identifies the producer. [Windows field descriptions](https://www.elastic.co/docs/reference/integrations/endpoint) |
| `EventData.ServiceFileName` or `EventData.ImagePath` | `winlog.event_data.ServiceFileName` | Path reported by the service-installation event. It does not show that the executable ran. [Microsoft event 4697](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4697) · [Windows field descriptions](https://www.elastic.co/docs/reference/integrations/endpoint) |
| `EventData.TaskName` | `winlog.event_data.TaskName` | Affected task. [Microsoft event 4698](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4698) · [Windows field descriptions](https://www.elastic.co/docs/reference/integrations/endpoint) |
| `EventData.ActionName` in TaskScheduler 200 or 201 | `winlog.event_data.ActionName` | Native action name in the documented `winlog.event_data` namespace. [Winlogbeat fields](https://www.elastic.co/docs/reference/beats/winlogbeat/exported-fields-winlog) · [EvtxECmd field map (MIT)](https://github.com/EricZimmerman/evtx/blob/d1364c1e59cc124d24643106cae7615476946372/evtx/Maps/Microsoft-Windows-TaskScheduler-Operational_Microsoft-Windows-TaskScheduler_201.map) |

The original event retains the task definition. This projection does not
interpret the task XML. Windows-specific optional fields may be omitted
individually when their values are malformed.

`evtx_query` keeps the event's native names. When there is room after
including the result rows, `common_field_names` identifies equivalent
fields from the reviewed channel, provider and EventID, including nested
`UserData` paths. These names document the mapping. Actual indexed values
still depend on the signed case format and the original field values.
Refresh the generated table with
`python3 scripts/schema/generate_evtx_field_names.py` after changing rules.
