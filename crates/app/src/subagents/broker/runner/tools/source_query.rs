//! Only the task that owns the authenticated proposal can acquire the capture.
use super::{AgentBatch, ChildReadResponse, ReadEffect, StartedSubagentPlan, invalid};
use crate::source_queries::SourceQueryError;
use crate::subagents::{
    ChildQueryContext, SubagentCheckpointV1, SubagentDigest, SubagentTaskSpec, TaskEvidenceResult,
    TaskQueryPartialReason,
};
use crate::{AppError, AuditEventKind, AuthorizedCall, CancellationToken, Engine};

pub(in crate::subagents::broker::runner) struct PendingSourceQuery {
    effect: ReadEffect,
    call: AuthorizedCall,
    checkpoint: SubagentCheckpointV1,
    plan: String,
    approval_required: bool,
    expires: std::time::Instant,
}

impl Engine<'_> {
    pub(super) async fn queue_child_source_query(
        &self,
        started: &StartedSubagentPlan,
        state: &super::TaskSession,
        effect: &ReadEffect,
        call: AuthorizedCall,
        cancel: &CancellationToken,
    ) -> Result<PendingSourceQuery, AppError> {
        let checkpoint = state.checkpoint.as_ref().ok_or_else(invalid)?;
        let context = ChildQueryContext::new(started, checkpoint, effect.proposal);
        let prepared = self
            .prepare_source_query(&call, Some(&context), cancel)
            .await?;
        let seconds = context
            .deadline()
            .saturating_sub(self.clock.now()?)
            .min(600);
        Ok(PendingSourceQuery {
            effect: effect.clone(),
            call,
            checkpoint: checkpoint.clone(),
            plan: prepared.plan_id,
            approval_required: prepared.needs_analyst_approval,
            expires: std::time::Instant::now() + std::time::Duration::from_secs(seconds),
        })
    }

    pub(super) async fn poll_child_source_query(
        &self,
        started: &StartedSubagentPlan,
        task: &SubagentTaskSpec,
        state: &mut super::TaskSession,
        pending: Box<PendingSourceQuery>,
        cancel: &CancellationToken,
    ) -> Result<bool, AppError> {
        if cancel.is_cancelled()
            || self.clock.now()? >= task.deadline_at
            || std::time::Instant::now() >= pending.expires
        {
            self.finish_child_read(
                started,
                task,
                state,
                &pending.effect,
                Err(AppError::Cancelled),
            )?;
            return Ok(false);
        }
        if pending.approval_required
            && !self.child_source_query_approved(pending.call.case_id(), &pending.plan)?
        {
            state.pending_query = Some(pending);
            return Ok(true);
        }
        let response = self
            .run_child_source_query(started, task, &pending, cancel)
            .await;
        self.finish_child_read(started, task, state, &pending.effect, response)?;
        // The outer session processes the remaining batch in order, including
        // any second SourceQuery that itself needs Analyst review.
        Box::pin(self.execute_child_tools(started, task, state, vec![], cancel)).await
    }

    async fn run_child_source_query(
        &self,
        started: &StartedSubagentPlan,
        task: &SubagentTaskSpec,
        pending: &PendingSourceQuery,
        cancel: &CancellationToken,
    ) -> Result<ChildReadResponse, AppError> {
        let effect = &pending.effect;
        let call = &pending.call;
        let context = ChildQueryContext::new(started, &pending.checkpoint, effect.proposal);
        let capture = self
            .run_child_source_query_plan(call, &pending.plan, &context, cancel)
            .await?;
        if cancel.is_cancelled() || self.clock.now()? >= task.deadline_at {
            return Err(AppError::Cancelled);
        }
        let case = call.case_id();
        let _lock = self.repo.lock_case(case)?;
        let mut batch = AgentBatch::new(self, case, self.verifier.as_ref())?;
        let view = batch
            .journal
            .task_view(started, task.task_id, &self.policy)
            .map_err(|_| SourceQueryError::Subagent)?;
        let mut admitted = Vec::new();
        if capture.rows > 0 && !view.sources().contains(capture.capture.as_str()) {
            let hash = capture.capture.as_str();
            batch.push_evidenced_payload(
                AuditEventKind::ToolResult,
                &effect.attribution(task)?,
                false,
                Some(hash),
            )?;
            batch.publish(cancel)?;
            admitted.push(SubagentDigest::parse(hash).map_err(|_| invalid())?);
        }
        let text = capture.display_summary();
        let result = if capture.completeness.is_empty() && capture.rejected_rows == 0 {
            TaskEvidenceResult::Text(text)
        } else {
            TaskEvidenceResult::PartialText {
                text,
                reason: TaskQueryPartialReason::Coverage,
            }
        };
        Ok(ChildReadResponse::Remote { result, admitted })
    }
}
