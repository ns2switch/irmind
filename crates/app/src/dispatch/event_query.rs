use crate::event_query::{EventQuery, EventQueryAnswer, EventReadContext, invalid};
use crate::{
    AppError, AuditEventKind, AuthorizedCall, CancellationToken, CaseId, Engine, Screened,
};

impl Engine<'_> {
    pub(super) fn execute_event_query(
        &self,
        call: &AuthorizedCall,
        cancel: &CancellationToken,
    ) -> Result<Vec<u8>, AppError> {
        let query = EventQuery::parse(call.proposal_args())?;
        let policy = self.policy_for_case_unlocked(call.case_id())?;
        let scoped = self.guard.case_evidence_guard(call.case_id());
        let mut result = self.graph.query_indexed_events(
            call.case_id(),
            &query,
            EventReadContext {
                guard: scoped.as_deref().unwrap_or(self.guard.as_ref()),
                decoders: self.parser_catalog.as_ref(),
                organization_scope: policy.scope.as_ref(),
            },
            cancel,
        )?;
        crate::diagnostics::finish_native_index_count(
            &crate::Tool::EventQuery,
            &mut result.rows_inspected,
            &mut result.rows_pruned_by_index,
        );
        serde_json::to_vec(&result).map_err(|_| invalid())
    }

    pub(super) fn screen_event_query(
        &self,
        id: &CaseId,
        call: &AuthorizedCall,
        output: &[u8],
        hash: &str,
    ) -> Result<String, AppError> {
        let query = EventQuery::parse(call.proposal_args())?;
        let result: EventQueryAnswer = serde_json::from_slice(output).map_err(|_| invalid())?;
        for row in &result.rows {
            self.audit_screening(
                id,
                AuditEventKind::ToolResult.as_str(),
                Some(hash),
                &Screened {
                    text: String::new(),
                    detections: row.detections.clone(),
                },
            )?;
        }
        result.render_for_model(&query, self.policy.max_model_result_bytes)
    }
}
