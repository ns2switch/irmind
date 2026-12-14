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
        let mut lines = String::new();
        let mut visible = 0;
        let mut coordinates_only = 0;
        let retrieved = result.rows.len();
        let coverage = result.status.label();
        let order = if query.descending {
            "descending"
        } else {
            "ascending"
        };
        let scoped = self.guard.case_evidence_guard(id);
        let guard = scoped.as_deref().unwrap_or(self.guard.as_ref());
        for (position, row) in result.rows.into_iter().enumerate() {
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
            let body = if query.fields.is_empty() {
                screened.text
            } else {
                project_screened_fields(&screened.text, &query.fields)?
            };
            let coordinate = format!(
                "{} source={}#{}",
                time.to_rfc3339(),
                source.as_str(),
                row.record_index
            );
            let line = format!("{coordinate} {body}\n");
            let room = max.saturating_sub(512).saturating_sub(lines.len());
            // Preserve a coordinate for subsequent matches before spending
            // the remaining bytes on a large result body.
            let min_remaining = (retrieved - position - 1) * 176;
            if line.len() <= room.saturating_sub(min_remaining) {
                lines.push_str(&line);
            } else {
                let fallback = format!("{coordinate} [body omitted; use raw_records]\n");
                if fallback.len() > room {
                    break;
                }
                lines.push_str(&fallback);
                coordinates_only += 1;
            }
            visible += 1;
        }
        let next = if visible < retrieved || coordinates_only > 0 {
            " Response byte limit reached. Request fewer fields or narrow the time window or event selectors."
        } else if result.status != EvtxQueryStatus::Complete {
            " Narrow the interval or add an event selector before concluding absence."
        } else {
            ""
        };
        let header = format!(
            "EVTX [{from}, {to}): {coverage}; {} files and {} rows inspected; {} unavailable rows. Showing {visible} of {retrieved} retrieved rows in {order} timestamp order; {coordinates_only} coordinates have omitted bodies.{next}\n",
            result.files_inspected, result.rows_inspected, result.unavailable_rows,
        );
        if header.len() + lines.len() > max {
            return Ok(crate::ports::model::output::utf8_prefix("EVTX response limit", max).into());
        }
        Ok(format!("{header}{lines}"))
    }
}

fn project_screened_fields(text: &str, fields: &[EvtxProjectionField]) -> Result<String, AppError> {
    let (body, notice) = text.split_once("\nContentGuard: ").unwrap_or((text, ""));
    let Ok(value) = serde_json::from_str::<serde_json::Value>(body) else {
        // The guard can omit a whole row. Never select fields from raw input.
        return Ok(match body {
            "[UNTRUSTED_INSTRUCTION_REMOVED]" | "[STRUCTURED_RECORD_LIMIT]" => body,
            _ => "[STRUCTURED_RECORD_FORMAT_UNAVAILABLE]",
        }
        .into());
    };
    let mut projection = serde_json::Map::new();
    for field in fields {
        let key = format!("{}.{}", field.section, field.name);
        let section = value
            .get("Event")
            .and_then(|event| event.get(field.section));
        let selected = if field.section == "UserData" {
            // A UserData selector names a leaf, not a subtree or an array.
            section
                .and_then(|root| {
                    field
                        .name
                        .split('.')
                        .try_fold(root, |node, key| node.get(key))
                })
                .filter(|value| !value.is_object() && !value.is_array())
        } else {
            section.and_then(|section| section.get(&field.name))
        }
        .cloned()
        .unwrap_or(serde_json::Value::Null);
        projection.insert(key, selected);
    }
    let mut body = serde_json::to_string(&projection).map_err(|_| invalid_result())?;
    if !notice.is_empty() {
        use std::fmt::Write as _;
        let _ = write!(body, "\nContentGuard: {notice}");
    }
    Ok(body)
}

fn invalid_result() -> AppError {
    AppError::Fixed(crate::FixedAppError::PolicyInvalidLocalTool)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn userdata_projection_does_not_fall_back_or_expose_subtrees() {
        let fields = ["EventXML.Param1", "EventXML.Params", "EventXML.Param2"].map(|name| {
            EvtxProjectionField {
                section: "UserData",
                name: name.into(),
            }
        });
        let result = project_screened_fields(
            r#"{"Event":{"EventData":{"Param1":"different","Param2":"fallback"},"UserData":{"EventXML":{"Param1":"selected","Params":{"Secret":"hidden"}}}}}"#,
            &fields,
        )
        .unwrap_or_default();
        assert_eq!(
            result,
            r#"{"UserData.EventXML.Param1":"selected","UserData.EventXML.Param2":null,"UserData.EventXML.Params":null}"#
        );
    }

    #[test]
    fn projection_keeps_guard_decision_and_returns_only_requested_fields() {
        let fields = [EvtxProjectionField {
            section: "EventData",
            name: "TaskName".into(),
        }];
        let guard_output = r#"{"Event":{"EventData":{"TaskName":"ExampleTask","Other":"unused"}}}
ContentGuard: Event record.Event.attributes.xmlns · instruction-in-evidence · 1"#;
        let result = project_screened_fields(guard_output, &fields).unwrap_or_default();
        assert!(result.starts_with(r#"{"EventData.TaskName":"ExampleTask"}"#));
        assert!(result.contains("instruction-in-evidence"));
        assert!(!result.contains("Other"));
        assert_eq!(
            project_screened_fields("[UNTRUSTED_INSTRUCTION_REMOVED]", &fields).unwrap_or_default(),
            "[UNTRUSTED_INSTRUCTION_REMOVED]"
        );
    }
}
