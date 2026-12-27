use crate::event_query::{native_index_count_is_zero, native_index_count_note};
use crate::{AppError, AuditEventKind, AuthorizedCall, CancellationToken, CaseId, Engine};
use irmind_domain::{EvidenceHash, EvtxProjectionField, EvtxQuery, IndexedTime};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvtxQueryStatus {
    #[default]
    Complete,
    RowLimit,
    ScanLimit,
    Deadline,
    Unavailable,
    ResponseLimit,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvtxQueryRow {
    pub(crate) source_sha256: String,
    pub(crate) record_index: u64,
    pub(crate) timestamp: String,
    pub(crate) fields: String,
}

impl EvtxQueryRow {
    pub fn new(
        source_sha256: String,
        record_index: u64,
        timestamp: String,
        fields: String,
    ) -> Self {
        Self {
            source_sha256,
            record_index,
            timestamp,
            fields,
        }
    }

    #[must_use]
    pub fn encoded_upper_bound(&self) -> usize {
        // The fixed envelope includes the canonical hash, ordinal and timestamp.
        256 + self
            .fields
            .bytes()
            .map(|b| match b {
                b'"' | b'\\' | b'\n' | b'\r' | b'\t' => 2,
                0..=31 => 6,
                _ => 1,
            })
            .sum::<usize>()
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvtxQueryAnswer {
    pub files_inspected: usize,
    pub rows_inspected: usize,
    pub unavailable_rows: usize,
    pub status: EvtxQueryStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage_boundary: Option<String>,
    pub rows: Vec<EvtxQueryRow>,
    #[serde(default, skip_serializing_if = "native_index_count_is_zero")]
    pub rows_pruned_by_index: usize,
}

impl EvtxQueryStatus {
    fn label(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::RowLimit => "stopped at the row limit",
            Self::ScanLimit => "partial due to the scan limit",
            Self::Deadline => "partial due to the time limit",
            Self::Unavailable => "partial because verified fields or sources are unavailable",
            Self::ResponseLimit => "truncated at the response limit",
        }
    }
}

impl Engine<'_> {
    pub(super) fn execute_evtx_query(
        &self,
        call: &AuthorizedCall,
        cancel: &CancellationToken,
    ) -> Result<Vec<u8>, AppError> {
        let query = EvtxQuery::parse(call.proposal_args()).map_err(|_| invalid_result())?;
        let scoped = self.guard.case_evidence_guard(call.case_id());
        let identity = scoped
            .as_deref()
            .unwrap_or(self.guard.as_ref())
            .native_index_identity();
        let result = self.graph.query_guarded_indexed_evtx(
            call.case_id(),
            &query,
            identity.as_deref(),
            cancel,
        )?;
        serde_json::to_vec(&result).map_err(|_| invalid_result())
    }

    pub(super) fn screen_evtx_query(
        &self,
        id: &CaseId,
        call: &AuthorizedCall,
        raw: &[u8],
        hash: &str,
    ) -> Result<String, AppError> {
        let result: EvtxQueryAnswer = serde_json::from_slice(raw).map_err(|_| invalid_result())?;
        let query = EvtxQuery::parse(call.proposal_args()).map_err(|_| invalid_result())?;
        let max = self.policy.max_model_result_bytes;
        let from = call.arg("from").ok_or_else(invalid_result)?;
        let to = call.arg("to").ok_or_else(invalid_result)?;
        let mut rendered = Vec::new();
        let mut used = 0;
        let row_budget = max.saturating_sub(256);
        let mut status = result.status;
        let mut response_limited = false;
        let scoped = self.guard.case_evidence_guard(id);
        let guard = scoped.as_deref().unwrap_or(self.guard.as_ref());
        for row in &result.rows {
            let source = EvidenceHash::parse(&row.source_sha256).map_err(|_| invalid_result())?;
            let time =
                IndexedTime::from_rfc3339(&row.timestamp, false).map_err(|_| invalid_result())?;
            let screened =
                guard.screen_evidence_record(&row.fields, crate::GuardRecordSchema::Evtx)?;
            self.audit_screening(
                id,
                AuditEventKind::ToolResult.as_str(),
                Some(hash),
                &screened,
            )?;
            let (body, with_aliases) = evtx_row_view(&screened.text, &query.fields)?;
            let prefix = format!(
                "{} source={}#{} ",
                time.to_rfc3339(),
                source.as_str(),
                row.record_index,
            );
            let necessary = prefix.len() + body.len() + 1;
            // Keep the original rows and their coordinates before spending
            // any bytes on optional common field names.
            if used + necessary > row_budget {
                response_limited = true;
                if matches!(
                    status,
                    EvtxQueryStatus::Complete | EvtxQueryStatus::RowLimit
                ) {
                    status = EvtxQueryStatus::ResponseLimit;
                }
                break;
            }
            used += necessary;
            rendered.push((prefix, body, with_aliases));
        }
        let header = evtx_header(
            &result,
            (from, to),
            status,
            rendered.len(),
            (query.descending, !response_limited),
            max.saturating_sub(used),
        );
        if header.len() > max {
            return Ok(crate::ports::model::output::utf8_prefix("EVTX response limit", max).into());
        }
        let mut available = max.saturating_sub(header.len() + used);
        let mut output = header;
        for (prefix, body, annotated) in rendered {
            let body = annotated
                .filter(|annotated| {
                    let extra = annotated.len().saturating_sub(body.len());
                    if extra <= available {
                        available -= extra;
                        true
                    } else {
                        false
                    }
                })
                .unwrap_or(body);
            output.push_str(&prefix);
            output.push_str(&body);
            output.push('\n');
        }
        Ok(output)
    }
}

fn evtx_header(
    result: &EvtxQueryAnswer,
    (from, to): (&str, &str),
    status: EvtxQueryStatus,
    visible: usize,
    (descending, show_boundary): (bool, bool),
    budget: usize,
) -> String {
    let pruned = native_index_count_note(result.rows_pruned_by_index);
    let mut header = format!(
        "EVTX [{from}, {to}): {}; {} files and {} rows inspected; {} unavailable rows; {visible} hits returned.{pruned}\n",
        status.label(),
        result.files_inspected,
        result.rows_inspected,
        result.unavailable_rows,
    );
    if show_boundary
        && status != EvtxQueryStatus::Complete
        && let Some(boundary) = result.coverage_boundary.as_deref()
        && let Ok(boundary) = IndexedTime::from_rfc3339(boundary, false)
    {
        let comparison = if descending { "after" } else { "before" };
        let anchor = if descending {
            "to just after it"
        } else {
            "from there"
        };
        let coverage = format!(
            " Complete strictly {comparison} {}. Set {anchor} and skip repeated citations.",
            boundary.to_rfc3339()
        );
        if header.len() + coverage.len() <= budget {
            header.pop();
            header.push_str(&coverage);
            header.push('\n');
        }
    }
    header
}

fn evtx_row_view(
    text: &str,
    fields: &[EvtxProjectionField],
) -> Result<(String, Option<String>), AppError> {
    let (body, notice) = text.split_once("\nContentGuard: ").unwrap_or((text, ""));
    let Ok(value) = serde_json::from_str::<serde_json::Value>(body) else {
        // The guard can omit a whole row. Never select fields from raw input.
        return Ok(if fields.is_empty() {
            (text.into(), None)
        } else {
            (
                match body {
                    "[UNTRUSTED_INSTRUCTION_REMOVED]" | "[STRUCTURED_RECORD_LIMIT]" => body,
                    _ => "[STRUCTURED_RECORD_FORMAT_UNAVAILABLE]",
                }
                .into(),
                None,
            )
        });
    };
    let aliases = evtx_field_aliases(&value, fields);
    if fields.is_empty() {
        let annotated = annotate_row(value, aliases, notice)?;
        return Ok((text.into(), annotated));
    }

    let mut projection = serde_json::Map::new();
    for field in fields {
        let key = format!("{}.{}", field.section, field.name);
        let selected = value["Event"][field.section][&field.name].clone();
        projection.insert(key, selected);
    }
    let projection = serde_json::Value::Object(projection);
    let unchanged = encode_evtx_view(&projection, notice)?;
    let annotated = annotate_row(projection, aliases, notice)?;
    Ok((unchanged, annotated))
}

fn annotate_row(
    mut body: serde_json::Value,
    aliases: serde_json::Map<String, serde_json::Value>,
    notice: &str,
) -> Result<Option<String>, AppError> {
    let Some(object) = body.as_object_mut() else {
        return Ok(None);
    };
    if aliases.is_empty() || object.contains_key("common_field_names") {
        return Ok(None);
    }
    object.insert(
        "common_field_names".into(),
        serde_json::Value::Object(aliases),
    );
    encode_evtx_view(&body, notice).map(Some)
}

fn encode_evtx_view(value: &serde_json::Value, notice: &str) -> Result<String, AppError> {
    let mut body = serde_json::to_string(value).map_err(|_| invalid_result())?;
    if !notice.is_empty() {
        use std::fmt::Write as _;
        let _ = write!(body, "\nContentGuard: {notice}");
    }
    Ok(body)
}

type FieldNames = serde_json::Map<String, serde_json::Value>;

struct TableFieldName {
    channel: &'static str,
    provider: &'static str,
    event_id: &'static str,
    native: &'static str,
    common: &'static str,
    endpoint: Option<(&'static str, &'static str, &'static str)>,
}

fn reviewed_table_fields() -> &'static [TableFieldName] {
    use std::sync::OnceLock;
    static FIELDS: OnceLock<Vec<TableFieldName>> = OnceLock::new();
    FIELDS.get_or_init(|| {
        include_str!("evtx_field_names.tsv")
            .lines()
            .filter_map(|line| {
                let mut columns = line.split('\t');
                Some(TableFieldName {
                    channel: columns.next()?,
                    provider: columns.next()?,
                    event_id: columns.next()?,
                    native: columns.next()?,
                    common: columns.next()?,
                    endpoint: columns
                        .next()
                        .zip(columns.next())
                        .zip(columns.next())
                        .map(|((conversion, field), value)| (conversion, field, value)),
                })
            })
            .collect()
    })
}

fn evtx_field_aliases(record: &serde_json::Value, fields: &[EvtxProjectionField]) -> FieldNames {
    let event = &record["Event"];
    let system = &event["System"];
    let provider = system["Provider"]["#attributes"]["Name"].as_str();
    let channel = system["Channel"].as_str();
    let code = &system["EventID"];
    let code = code.get("#text").unwrap_or(code);
    let id = code.as_u64().or_else(|| code.as_str()?.parse().ok());
    let mut aliases = FieldNames::new();
    for (native, common) in [
        ("System.EventID", "event.code"),
        ("System.Channel", "winlog.channel"),
        ("System.Provider", "event.provider"),
    ] {
        add_field_alias(&mut aliases, event, fields, native, common);
    }
    let (Some(channel), Some(provider), Some(id)) = (channel, provider, id) else {
        return aliases;
    };
    let reviewed = reviewed_table_fields();
    let first =
        reviewed.partition_point(|entry| (entry.channel, entry.provider) < (channel, provider));
    let event_id = id.to_string();
    for entry in reviewed[first..]
        .iter()
        .take_while(|entry| (entry.channel, entry.provider) == (channel, provider))
        .filter(|entry| entry.event_id == "*" || entry.event_id == event_id)
    {
        if entry
            .endpoint
            .is_none_or(|rule| matches_endpoint(event, entry.native, rule))
        {
            add_field_alias(&mut aliases, event, fields, entry.native, entry.common);
        }
    }
    for (native, common) in windows_metadata_field_names(channel, provider, id) {
        add_field_alias(&mut aliases, event, fields, native, common);
    }
    aliases
}

fn matches_endpoint(
    event: &serde_json::Value,
    native: &str,
    (conversion, selector, expected): (&str, &str, &str),
) -> bool {
    use irmind_domain::{EntityIdentityScope, ObservedEntity, ObservedEntityKind};
    let read = |path: &str| path.split('.').try_fold(event, serde_json::Value::get);
    let Some(value) = read(native).and_then(serde_json::Value::as_str) else {
        return false;
    };
    if read(selector).and_then(serde_json::Value::as_str) != Some(expected) {
        return false;
    }
    let is_ip = value.parse::<std::net::IpAddr>().is_ok();
    match conversion {
        "endpoint_ip" => is_ip,
        "endpoint_domain" => {
            !is_ip
                && !value.ends_with("..")
                && value.bytes().any(|byte| byte.is_ascii_alphabetic())
                && ObservedEntity::try_new(
                    ObservedEntityKind::Domain,
                    &value.replace('_', "a"),
                    EntityIdentityScope::Global,
                )
                .is_ok()
        }
        _ => false,
    }
}

fn add_field_alias(
    aliases: &mut FieldNames,
    event: &serde_json::Value,
    fields: &[EvtxProjectionField],
    native: &str,
    common: &str,
) {
    let mut path = native.split('.');
    let (Some(section), Some(name)) = (path.next(), path.next()) else {
        return;
    };
    if !fields.is_empty()
        && !fields
            .iter()
            .any(|field| field.section == section && field.name == name)
    {
        return;
    }
    let value = path.fold(&event[section][name], |value, component| &value[component]);
    if !value.is_null() {
        aliases.insert(native.into(), common.into());
    }
}

fn windows_metadata_field_names(
    channel: &str,
    provider: &str,
    id: u64,
) -> &'static [(&'static str, &'static str)] {
    match (channel, provider, id) {
        ("Security", "Microsoft-Windows-Security-Auditing", 4624 | 4634) => &[
            ("EventData.LogonType", "winlog.logon.type"),
            ("EventData.TargetLogonId", "winlog.logon.id"),
        ],
        ("Security", "Microsoft-Windows-Security-Auditing", 4625) => {
            &[("EventData.LogonType", "winlog.logon.type")]
        }
        ("Security", "Microsoft-Windows-Security-Auditing", 4647 | 4648) => {
            &[("EventData.SubjectLogonId", "winlog.logon.id")]
        }
        ("Security", "Microsoft-Windows-Security-Auditing", 4778 | 4779) => {
            &[("EventData.LogonID", "winlog.logon.id")]
        }
        ("Security", "Microsoft-Windows-Security-Auditing", 4697) => &[
            ("EventData.ServiceName", "winlog.event_data.ServiceName"),
            (
                "EventData.ServiceFileName",
                "winlog.event_data.ServiceFileName",
            ),
        ],
        ("Security", "Microsoft-Windows-Security-Auditing", 4698..=4702)
        | (
            "Microsoft-Windows-TaskScheduler/Operational",
            "Microsoft-Windows-TaskScheduler",
            106 | 140 | 141,
        ) => &[("EventData.TaskName", "winlog.event_data.TaskName")],
        (
            "Microsoft-Windows-TaskScheduler/Operational",
            "Microsoft-Windows-TaskScheduler",
            200 | 201,
        ) => &[
            ("EventData.TaskName", "winlog.event_data.TaskName"),
            ("EventData.ActionName", "winlog.event_data.ActionName"),
        ],
        ("System", "Service Control Manager", 7034 | 7036) => {
            &[("EventData.param1", "winlog.event_data.ServiceName")]
        }
        ("System", "Service Control Manager", 7040) => {
            &[("EventData.param4", "winlog.event_data.ServiceName")]
        }
        ("System", "Service Control Manager", 7045) => &[
            ("EventData.ServiceName", "winlog.event_data.ServiceName"),
            ("EventData.ImagePath", "winlog.event_data.ServiceFileName"),
        ],
        _ => &[],
    }
}

fn invalid_result() -> AppError {
    AppError::Fixed(crate::FixedAppError::PolicyInvalidLocalTool)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_view_keeps_native_values_and_adds_only_known_aliases() {
        let rendered = r##"{"Event":{"System":{"EventID":"4624","Channel":"Security","Provider":{"#attributes":{"Name":"Microsoft-Windows-Security-Auditing"}}},"EventData":{"IpAddress":"192.0.2.1","Generic":"keep"}}}"##;
        let (original, with_aliases) = evtx_row_view(rendered, &[]).unwrap_or_default();
        assert_eq!(original, rendered);
        let value: serde_json::Value =
            serde_json::from_str(&with_aliases.unwrap_or_default()).unwrap_or_default();
        assert_eq!(value["Event"]["EventData"]["IpAddress"], "192.0.2.1");
        assert_eq!(value["Event"]["EventData"]["Generic"], "keep");
        assert_eq!(
            value["common_field_names"]["EventData.IpAddress"],
            "source.ip"
        );
        assert!(
            value["common_field_names"]
                .get("EventData.Generic")
                .is_none()
        );
    }

    #[test]
    fn aliases_include_new_rules_and_resolve_rdp_endpoints_from_the_record() {
        let event = serde_json::json!({"Event":{
            "System":{"EventID":"5156","Channel":"Security",
                "Provider":{"#attributes":{"Name":"Microsoft-Windows-Security-Auditing"}}},
            "EventData":{"DestAddress":"192.0.2.21"}
        }});
        assert_eq!(
            evtx_field_aliases(&event, &[])["EventData.DestAddress"],
            "destination.ip"
        );
        for (code, name) in [("1024", "Server Name"), ("1102", "ServerAddress")] {
            for (value, expected) in [
                ("192.0.2.21", Some("destination.ip")),
                ("2001:db8::1", Some("destination.ip")),
                ("workstation", Some("destination.domain")),
                ("work_station", Some("destination.domain")),
                ("work_station.example.test", Some("destination.domain")),
                ("rdp.example.test", Some("destination.domain")),
                ("rdp.example.test.", Some("destination.domain")),
                ("rdp.example.test..", None),
                ("", None),
                ("https://example.test", None),
                ("[UNTRUSTED_INSTRUCTION_REMOVED]", None),
            ] {
                let event = serde_json::json!({"Event":{
                    "System":{"EventID":code,"Channel":"Microsoft-Windows-TerminalServices-RDPClient/Operational",
                        "Provider":{"#attributes":{"Name":"Microsoft-Windows-TerminalServices-ClientActiveXCore"}}},
                    "EventData":{"Name":name,"Value":value}
                }});
                assert_eq!(
                    evtx_field_aliases(&event, &[])
                        .get("EventData.Value")
                        .and_then(serde_json::Value::as_str),
                    expected
                );
                let mut other = event;
                other["Event"]["EventData"]["Name"] = "Another value".into();
                assert!(!evtx_field_aliases(&other, &[]).contains_key("EventData.Value"));
                assert_eq!(other["Event"]["EventData"]["Value"], value);
            }
        }
    }

    #[test]
    fn nested_aliases_follow_the_reviewed_channel_provider_and_event() {
        let input = r##"{"Event":{"System":{"EventID":{"#text":"21"},"Channel":"Microsoft-Windows-TerminalServices-LocalSessionManager/Operational","Provider":{"#attributes":{"Name":"Microsoft-Windows-TerminalServices-LocalSessionManager"}}},"UserData":{"EventXML":{"Address":"192.0.2.1","SessionID":"7","OtherField":"leave intact"}}}}"##;
        let fields = [EvtxProjectionField {
            section: "UserData",
            name: "EventXML".into(),
        }];
        let (original, annotated) = evtx_row_view(input, &fields).unwrap_or_default();
        let view: serde_json::Value =
            serde_json::from_str(&annotated.unwrap_or_default()).unwrap_or_default();
        let original: serde_json::Value = serde_json::from_str(&original).unwrap_or_default();
        assert_eq!(view["UserData.EventXML"], original["UserData.EventXML"]);
        assert_eq!(
            view["common_field_names"]["UserData.EventXML.Address"],
            "source.ip"
        );
        assert_eq!(
            view["common_field_names"]["UserData.EventXML.SessionID"],
            "irmind.session.id"
        );
        assert_eq!(
            view["common_field_names"]
                .as_object()
                .map(serde_json::Map::len),
            Some(2)
        );
        for wrong in [
            input.replace(
                "LocalSessionManager/Operational",
                "LocalSessionManager/Analytic",
            ),
            input.replace(
                "Name\":\"Microsoft-Windows-TerminalServices-LocalSessionManager",
                "Name\":\"OtherProvider",
            ),
            input.replace("#text\":\"21", "#text\":\"999"),
        ] {
            let (_, annotated) = evtx_row_view(&wrong, &fields).unwrap_or_default();
            assert!(annotated.is_none());
        }
    }

    #[test]
    fn projection_keeps_guard_decision_and_returns_only_requested_fields() {
        let fields = [EvtxProjectionField {
            section: "EventData",
            name: "TaskName".into(),
        }];
        let guard_output = r##"{"Event":{"System":{"EventID":200,"Channel":"Microsoft-Windows-TaskScheduler/Operational","Provider":{"#attributes":{"Name":"Microsoft-Windows-TaskScheduler"}}},"EventData":{"TaskName":"ExampleTask","Other":"unused"}}}
ContentGuard: Event record.Event.attributes.xmlns · instruction-in-evidence · 1"##;
        let (body, annotated) = evtx_row_view(guard_output, &fields).unwrap_or_default();
        let result = annotated.unwrap_or(body);
        let (body, _) = result.split_once("\nContentGuard: ").unwrap_or_default();
        let body: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
        assert_eq!(body["EventData.TaskName"], "ExampleTask");
        assert_eq!(
            body["common_field_names"]["EventData.TaskName"],
            "winlog.event_data.TaskName"
        );
        assert!(result.contains("instruction-in-evidence"));
        assert!(!result.contains("Other"));
        assert_eq!(
            evtx_row_view("[UNTRUSTED_INSTRUCTION_REMOVED]", &fields)
                .unwrap_or_default()
                .0,
            "[UNTRUSTED_INSTRUCTION_REMOVED]"
        );
    }
}
