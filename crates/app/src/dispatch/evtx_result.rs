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
    pub rows: Vec<EvtxQueryRow>,
}

impl EvtxQueryStatus {
    fn label(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::RowLimit => "truncated at the row limit; more matching rows exist",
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
        let result = self
            .graph
            .query_indexed_evtx(call.case_id(), &query, cancel)?;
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
        let scoped = self.guard.case_evidence_guard(id);
        let guard = scoped.as_deref().unwrap_or(self.guard.as_ref());
        for row in result.rows {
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
        let visible = rendered.len();
        let header = format!(
            "EVTX [{from}, {to}): {}; {} files and {} rows inspected; {} unavailable rows; {visible} hits returned.\n",
            status.label(),
            result.files_inspected,
            result.rows_inspected,
            result.unavailable_rows,
        );
        if header.len() > max {
            return Ok(crate::ports::model::output::utf8_prefix("EVTX response limit", max).into());
        }
        let mut output = header;
        let mut available = row_budget.saturating_sub(used);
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
    if fields.is_empty() {
        let mut aliases = serde_json::Map::new();
        for section in ["System", "EventData", "UserData"] {
            if let Some(fields) = value["Event"][section].as_object() {
                for name in fields.keys() {
                    let field = EvtxProjectionField {
                        section,
                        name: name.clone(),
                    };
                    if let Some(common) = stable_common_field_name(&field, &value) {
                        aliases.insert(format!("{section}.{name}"), common.into());
                    }
                }
            }
        }
        let annotated = annotate_row(value, aliases, notice)?;
        return Ok((text.into(), annotated));
    }

    let mut projection = serde_json::Map::new();
    let mut aliases = serde_json::Map::new();
    for field in fields {
        let key = format!("{}.{}", field.section, field.name);
        let selected = value["Event"][field.section][&field.name].clone();
        if let Some(alias) = stable_common_field_name(field, &value) {
            aliases.insert(key.clone(), alias.into());
        }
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

fn stable_common_field_name(
    field: &EvtxProjectionField,
    record: &serde_json::Value,
) -> Option<&'static str> {
    use irmind_domain::CommonField;
    let system = &record["Event"]["System"];
    let provider = system["Provider"]["#attributes"]["Name"].as_str();
    let channel = system["Channel"].as_str();
    let code = &system["EventID"];
    let code = code.get("#text").unwrap_or(code);
    let id = code.as_u64().or_else(|| code.as_str()?.parse().ok());
    let security =
        channel == Some("Security") && provider == Some("Microsoft-Windows-Security-Auditing");
    let service_manager = channel == Some("System") && provider == Some("Service Control Manager");
    let scheduler = channel == Some("Microsoft-Windows-TaskScheduler/Operational")
        && provider == Some("Microsoft-Windows-TaskScheduler");
    Some(match (field.section, field.name.as_str()) {
        ("System", "EventID") => "event.code",
        ("System", "Provider") => CommonField::EventProvider.as_str(),
        ("System", "Channel") => CommonField::WinlogChannel.as_str(),
        ("System", "Computer") if security || service_manager || scheduler => {
            CommonField::HostName.as_str()
        }
        ("EventData", "TargetLogonId") if security && matches!(id, Some(4624 | 4634)) => {
            CommonField::WinlogLogonId.as_str()
        }
        ("EventData", "SubjectLogonId") if security && matches!(id, Some(4647 | 4648)) => {
            CommonField::WinlogLogonId.as_str()
        }
        ("EventData", "LogonID") if security && matches!(id, Some(4778 | 4779)) => {
            CommonField::WinlogLogonId.as_str()
        }
        ("EventData", "param1") if service_manager && matches!(id, Some(7034 | 7036)) => {
            CommonField::WinlogServiceName.as_str()
        }
        ("EventData", "param4") if service_manager && id == Some(7040) => {
            CommonField::WinlogServiceName.as_str()
        }
        ("EventData", "NewProcessName") if security && id == Some(4688) => {
            CommonField::ProcessExecutable.as_str()
        }
        ("EventData", "CommandLine") if security && id == Some(4688) => {
            CommonField::ProcessCommandLine.as_str()
        }
        ("EventData", "IpPort")
            if security && matches!(id, Some(4624 | 4625 | 4768 | 4769 | 4771 | 5140 | 5145)) =>
        {
            CommonField::SourcePort.as_str()
        }
        ("EventData", "TargetUserName") if security && matches!(id, Some(4624 | 4625 | 4634)) => {
            CommonField::UserName.as_str()
        }
        ("EventData", "IpAddress")
            if security && matches!(id, Some(4624 | 4625 | 4768 | 4769 | 4771 | 5140 | 5145)) =>
        {
            CommonField::SourceIp.as_str()
        }
        ("EventData", "LogonType") if security && matches!(id, Some(4624 | 4625 | 4634)) => {
            CommonField::WinlogLogonType.as_str()
        }
        ("EventData", "ServiceName")
            if (security && id == Some(4697)) || (service_manager && id == Some(7045)) =>
        {
            CommonField::WinlogServiceName.as_str()
        }
        ("EventData", "ServiceFileName") if security && id == Some(4697) => {
            CommonField::WinlogServiceFileName.as_str()
        }
        ("EventData", "ImagePath") if service_manager && id == Some(7045) => {
            CommonField::WinlogServiceFileName.as_str()
        }
        ("EventData", "TaskName")
            if (security && matches!(id, Some(4698..=4702)))
                || (scheduler && matches!(id, Some(106 | 140 | 141 | 200 | 201))) =>
        {
            CommonField::WinlogTaskName.as_str()
        }
        ("EventData", "ActionName") if scheduler && matches!(id, Some(200 | 201)) => {
            CommonField::WinlogActionName.as_str()
        }
        _ => return None,
    })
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
