use crate::{AppError, AuditEventKind, AuthorizedCall, CancellationToken, CaseId, Engine};
use irmind_domain::{EvidenceHash, EvtxQuery, IndexedTime};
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
            Self::RowLimit => "truncated at the row limit",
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
        let max = self.policy.max_model_result_bytes;
        let from = call.arg("from").ok_or_else(invalid_result)?;
        let to = call.arg("to").ok_or_else(invalid_result)?;
        let mut lines = String::new();
        let mut visible = 0;
        let mut status = result.status;
        for row in result.rows {
            let source = EvidenceHash::parse(&row.source_sha256).map_err(|_| invalid_result())?;
            let time =
                IndexedTime::from_rfc3339(&row.timestamp, false).map_err(|_| invalid_result())?;
            let screened = self.guard.screen_structured_record(&row.fields)?;
            self.audit_screening(
                id,
                AuditEventKind::ToolResult.as_str(),
                Some(hash),
                &screened,
            )?;
            let line = format!(
                "{} source={}#{} {}\n",
                time.to_rfc3339(),
                source.as_str(),
                row.record_index,
                screened.text
            );
            // Reserve the fixed metadata and keep each row and coordinate intact.
            if lines.len() + line.len() > max.saturating_sub(256) {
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
        Ok(format!("{header}{lines}"))
    }
}

fn invalid_result() -> AppError {
    AppError::Fixed(crate::FixedAppError::PolicyInvalidLocalTool)
}
