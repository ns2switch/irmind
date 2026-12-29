use crate::event_query::native_index_count_is_zero;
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
        let mut result = self.graph.query_guarded_indexed_evtx(
            call.case_id(),
            &query,
            identity.as_deref(),
            cancel,
        )?;
        crate::diagnostics::finish_native_index_count(
            &crate::Tool::EvtxQuery,
            &mut result.rows_inspected,
            &mut result.rows_pruned_by_index,
        );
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
            let body = if query.fields.is_empty() {
                screened.text
            } else {
                project_screened_fields(&screened.text, &query.fields)?
            };
            let line = format!(
                "{} source={}#{} {}\n",
                time.to_rfc3339(),
                source.as_str(),
                row.record_index,
                body
            );
            // Reserve the fixed metadata and keep each row and coordinate intact.
            if lines.len() + line.len() > max.saturating_sub(256) {
                response_limited = true;
                if matches!(
                    status,
                    EvtxQueryStatus::Complete | EvtxQueryStatus::RowLimit
                ) {
                    status = EvtxQueryStatus::ResponseLimit;
                }
                break;
            }
            lines.push_str(&line);
            visible += 1;
        }
        let mut header = evtx_header((from, to), status, &result, visible);
        if header.len() > max {
            return Ok(crate::ports::model::output::utf8_prefix("EVTX response limit", max).into());
        }
        if !response_limited
            && status != EvtxQueryStatus::Complete
            && let Some(boundary) = result.coverage_boundary
            && let Ok(boundary) = IndexedTime::from_rfc3339(&boundary, false)
        {
            let comparison = if query.descending { "after" } else { "before" };
            let anchor = if query.descending {
                "to just after it"
            } else {
                "from there"
            };
            let coverage = format!(
                " Complete strictly {comparison} {}. Set {anchor} and skip repeated citations.",
                boundary.to_rfc3339()
            );
            if header.len() + coverage.len() + lines.len() <= max {
                header.pop();
                header.push_str(&coverage);
                header.push('\n');
            }
        }
        Ok(format!("{header}{lines}"))
    }
}

fn evtx_header(
    (from, to): (&str, &str),
    status: EvtxQueryStatus,
    result: &EvtxQueryAnswer,
    visible: usize,
) -> String {
    format!(
        "EVTX [{from}, {to}): {}; {} files and {} rows inspected; {} unavailable rows; {visible} hits returned.\n",
        status.label(),
        result.files_inspected,
        result
            .rows_inspected
            .saturating_add(result.rows_pruned_by_index),
        result.unavailable_rows,
    )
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
        let selected = value
            .get("Event")
            .and_then(|event| event.get(field.section))
            .and_then(|section| section.get(&field.name))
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
    fn model_header_counts_native_checks_as_inspected_without_exposing_the_index() {
        let baseline = EvtxQueryAnswer {
            files_inspected: 1,
            rows_inspected: 8,
            ..EvtxQueryAnswer::default()
        };
        let indexed = EvtxQueryAnswer {
            files_inspected: 1,
            rows_inspected: 3,
            rows_pruned_by_index: 5,
            ..EvtxQueryAnswer::default()
        };
        let interval = ("2025-01-01T10:00:00Z", "2025-01-01T11:00:00Z");
        let text = evtx_header(interval, EvtxQueryStatus::Complete, &indexed, 1);
        assert_eq!(
            text,
            evtx_header(interval, EvtxQueryStatus::Complete, &baseline, 1)
        );
        assert_eq!(
            text,
            "EVTX [2025-01-01T10:00:00Z, 2025-01-01T11:00:00Z): complete; 1 files and 8 rows inspected; 0 unavailable rows; 1 hits returned.\n"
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
