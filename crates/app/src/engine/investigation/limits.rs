use super::{TurnContext, compaction::context_bytes};
use crate::{
    AppError, AuditEventKind, CancellationToken, CaseId, CompletionMessage, CompletionRequest,
    Engine, LlmPort, MessageRole, ModelProgress, ModelResponse, ModelUsage,
};

#[derive(Clone, Copy)]
pub(super) enum TurnLimit {
    ModelRounds,
    ModelTokens,
    ToolCalls,
    CloudTransfer,
}

impl TurnLimit {
    fn reason(self) -> &'static str {
        match self {
            Self::ModelRounds => "model round limit",
            Self::ModelTokens => "model token limit",
            Self::ToolCalls => "case tool call limit",
            Self::CloudTransfer => "case cloud transfer limit",
        }
    }

    fn continuation_hint(self) -> &'static str {
        match self {
            Self::ModelRounds => "Use /continue to resume.",
            _ => {
                "Use /budget to review or increase the signed case allocation before /continue; the organization ceiling still applies."
            }
        }
    }
}

impl Engine<'_> {
    pub(super) async fn finish_token_exhaustion(
        &self,
        id: &CaseId,
        answer: &str,
        turn: &TurnContext,
        cancel: &CancellationToken,
    ) -> Result<String, AppError> {
        let summary = self.completed_work_summary(id).await?;
        let owned = id.clone();
        let notice = self
            .blocking_local(move |local| {
                Ok(local
                    .case_budget_unlocked(&owned)?
                    .notice("model token limit"))
            })
            .await?;
        self.finish_turn_answer(
            id,
            &format!(
                "{answer}\n{summary}\n\n{notice} Use /continue after reviewing the allocation."
            ),
            turn,
            cancel,
        )
        .await
    }

    pub(super) async fn completed_work_summary(&self, id: &CaseId) -> Result<String, AppError> {
        let id = id.clone();
        self.blocking_local(move |local| {
            let entries = local.audit_log.entries(&id)?;
            let recent = entries.iter().rev().take_while(|e| e.kind != AuditEventKind::Prompt);
            let completed = recent.filter(|e| e.kind == AuditEventKind::ToolResult).count();
            let findings = local.findings_unlocked(&id, &entries)?.len();
            Ok(format!("Recorded work: {completed} completed tool results in this turn; {findings} case findings remain available. Review pending approvals and findings before continuing."))
        }).await
    }

    pub(super) async fn finish_limited_turn(
        &self,
        id: &CaseId,
        model: &dyn LlmPort,
        turn: &mut TurnContext,
        limit: TurnLimit,
        cancel: &CancellationToken,
        on_text: &(dyn Fn(ModelProgress) + Send + Sync),
    ) -> Result<String, AppError> {
        let reason = limit.reason();
        self.audit_local(
            id,
            crate::AuditOrigin::Policy,
            AuditEventKind::BudgetExceeded,
            reason,
            None,
        )
        .await?;
        let used = self.used_model_tokens(id).await?;
        let remaining = turn.budget.model_tokens.saturating_sub(used);
        let hint = limit.continuation_hint();
        let owned = id.clone();
        let notice = self
            .blocking_local(move |local| Ok(local.case_budget_unlocked(&owned)?.notice(reason)))
            .await?;
        let round = self.next_investigation_round(id, turn).await?;
        if remaining == 0
            || round > self.policy.max_model_rounds_per_turn
            || matches!(limit, TurnLimit::ModelTokens)
        {
            let summary = self.completed_work_summary(id).await?;
            return self
                .finish_answer(id, &format!("{summary}\n\n{notice} {hint}"), cancel)
                .await;
        }
        let instruction = CompletionMessage::text(
            MessageRole::System,
            format!(
                "The {reason} was reached. Summarize verified findings and pending work. Do not use tools. End with: {hint}"
            ),
        );
        let reserve = context_bytes(std::slice::from_ref(&instruction));
        if let Some(answer) = self
            .compact_or_finish(id, model, turn, reserve, cancel)
            .await?
        {
            return Ok(answer);
        }
        let mut messages = turn.messages.clone();
        messages.push(instruction);
        let request = CompletionRequest {
            messages,
            tools: Vec::new(),
        };
        let sent_aggregates = turn.aggregates_in_request(&request);
        on_text(ModelProgress::RoundStarted {
            round,
            limit: self.policy.max_model_rounds_per_turn,
        });
        let (answer, usage) = match self
            .complete_model_request(
                id,
                model,
                request,
                "tool-free limit summary",
                cancel,
                on_text,
            )
            .await
        {
            Err(AppError::Fixed(crate::FixedAppError::PolicyModelRequestExceedsBudget)) => {
                let summary = self.completed_work_summary(id).await?;
                return self
                    .finish_answer(id, &format!("{summary}\n\n{notice} {hint}"), cancel)
                    .await;
            }
            other => other?,
        };
        turn.delivered_aggregates.extend(sent_aggregates);
        self.finish_limited_reply(
            id,
            turn,
            (answer, usage),
            &format!("{notice} {hint}"),
            cancel,
        )
        .await
    }

    async fn finish_limited_reply(
        &self,
        id: &CaseId,
        turn: &TurnContext,
        (answer, usage): (ModelResponse, Option<ModelUsage>),
        notice: &str,
        cancel: &CancellationToken,
    ) -> Result<String, AppError> {
        if !answer.calls.is_empty() {
            return Err(AppError::Model(
                "provider returned tools when none were offered".into(),
            ));
        }
        self.record_model_reply(id, &answer.raw).await?;
        let used = self.used_model_tokens(id).await?;
        self.record_model_usage(id, usage, used, turn.budget.model_tokens)
            .await?;
        let mut summary = if answer.text.trim().is_empty() {
            format!(
                "No model summary text was returned. {}",
                self.completed_work_summary(id).await?
            )
        } else {
            answer.text
        };
        if answer.truncated {
            summary.push_str("\n[The model summary was cut off. Sections and citations missing from the received text remain unanswered.]");
        }
        self.finish_turn_answer(id, &format!("{summary}\n\n{notice}"), turn, cancel)
            .await
    }
}
