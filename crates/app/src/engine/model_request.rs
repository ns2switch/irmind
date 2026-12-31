use crate::ports::model::output::{CONTINUE_INSTRUCTION, PROVIDER_NOTICE, SECURITY_NOTICE};
use crate::{
    AppError, CancellationToken, CaseId, CompletionRequest, Engine, FixedAppError, LlmPort,
    ModelResponse, ModelUsage, collect_model_stream_with_progress,
};

use crate::case_budget::{BOUNDED_REQUEST_LABEL, ModelReservation};

#[derive(Clone, Copy)]
struct Admission {
    bounds: crate::ModelRequestBounds,
    used: u64,
    limit: u64,
    seq: u64,
    reservation: ModelReservation,
}
const BOUND_VIOLATION: &str = "provider exceeded the reserved case request bounds";
const TOKEN_BUDGET_STOP: &str =
    "The case token budget is exhausted. Review /budget before another request.";

impl Engine<'_> {
    pub(super) async fn record_model_reply(&self, id: &CaseId, text: &str) -> Result<(), AppError> {
        let screened = crate::ports::model::output::screen_output(self.guard.as_ref(), text)?;
        let owned = id.clone();
        self.blocking_local(move |local| {
            local
                .audit_model_text(&owned, crate::AuditEventKind::ModelReply, &screened)
                .map(|_| ())
        })
        .await
    }

    pub(super) async fn complete_model_request(
        &self,
        id: &CaseId,
        model: &dyn LlmPort,
        request: CompletionRequest,
        label: &str,
        cancel: &CancellationToken,
        on_progress: &(dyn Fn(crate::ModelProgress) + Send + Sync),
    ) -> Result<(ModelResponse, Option<ModelUsage>), AppError> {
        let on_text = |text: &str| on_progress(crate::ModelProgress::TextDelta(text.to_owned()));
        model.output_profile().parameter_value()?;
        let (mut first, usage) = self
            .request_with_retry(
                id,
                model,
                &request,
                (label, request_nonce(&request)),
                cancel,
                on_progress,
            )
            .await?;
        if first.truncated && !first.calls.is_empty() {
            first.calls.clear();
            first.text.push_str("\n\n[The model's tool request was cut off and was not executed. The investigation is incomplete.]");
            return Ok((first, usage));
        }
        if !first.truncated || first.text.len() > 1_000_000 || first.text.ends_with(SECURITY_NOTICE)
        {
            return Ok((first, usage));
        }
        let nonce = request_nonce(&request);
        let bounded = model.case_request_bounds(&request)?.is_some();
        let (used, limit) = match self.continuation_budget(id, usage, bounded, nonce).await? {
            ContinuationAdmission::Start { used, limit } => (used, limit),
            ContinuationAdmission::Stop(hint) => {
                first.text.push_str("\n\n");
                first.text.push_str(hint);
                return Ok((first, usage));
            }
        };
        let next = continuing_request(request, self.guard.as_ref(), &first.text)?;
        if !continuation_fits(model, &next, usage, used, limit)? {
            first.text.push_str("\n\nAutomatic continuation does not fit the remaining case token budget. Review /budget.");
            return Ok((first, usage));
        }
        self.record_model_reply(id, &first.raw).await?;
        self.record_model_usage(id, usage, used, limit).await?;
        on_progress(crate::ModelProgress::Notice(format!(
            "{PROVIDER_NOTICE} Continuing once…"
        )));
        let (second, second_usage) = match self
            .model_request_once(
                id,
                model,
                next,
                "automatic provider-output continuation; no tools",
                cancel,
                &on_text,
            )
            .await
        {
            Ok(reply) => reply,
            Err(error) => {
                self.finish_answer(id, &format!("{}\n\n[The model reached its maximum output. Automatic continuation did not complete; the received answer is retained.]", first.text), cancel).await?;
                return Err(error);
            }
        };
        if !second.calls.is_empty() {
            self.record_model_reply(id, &second.raw).await?;
            let used = self.used_model_tokens(id).await?;
            self.record_model_usage(id, second_usage, used, limit)
                .await?;
            return Err(AppError::Model(
                "provider returned tools during a tool-free continuation".into(),
            ));
        }
        join_continuation(&mut first.text, &second.text);
        first.text.push_str("\n\n[");
        first.text.push_str(PROVIDER_NOTICE);
        first.text.push_str(" Continued automatically once.]");
        if second.truncated {
            first.text.push_str("\n\n[The continuation was also cut off. Sections and citations absent from the received text remain unanswered.]");
        }
        first.raw = second.raw;
        first.calls.clear();
        first.truncated = second.truncated;
        // The first usage/reply is already committed; callers commit the second.
        Ok((first, second_usage))
    }

    pub(super) async fn request_with_retry(
        &self,
        id: &CaseId,
        model: &dyn LlmPort,
        request: &CompletionRequest,
        (label, nonce): (&str, Option<String>),
        cancel: &CancellationToken,
        on_progress: &(dyn Fn(crate::ModelProgress) + Send + Sync),
    ) -> Result<(ModelResponse, Option<ModelUsage>), AppError> {
        let on_text = |text: &str| on_progress(crate::ModelProgress::TextDelta(text.to_owned()));
        let failed = match self
            .model_request_once(id, model, request.clone(), label, cancel, &on_text)
            .await
        {
            Err(error @ AppError::ProviderRetryable { .. }) => error,
            other => return other,
        };
        let AppError::ProviderRetryable { retry_after, .. } = failed else {
            return Err(failed);
        };
        // Tool calls are handed to the engine only once a response completes.
        // The failed request has already been audited and charged conservatively.
        let Some(bounds) = model.case_request_bounds(request)? else {
            return Err(failed);
        };
        let ContinuationAdmission::Start { used, limit } = self
            .continuation_budget(id, None, true, nonce.clone())
            .await?
        else {
            return Err(failed);
        };
        if (!request.tools.is_empty() || label.starts_with("conversation compaction"))
            && self
                .recorded_investigation_rounds(id, nonce)
                .await?
                .saturating_add(1)
                >= self.policy.max_model_rounds_per_turn
        {
            return Err(failed);
        }
        bounds.require_available(used, limit)?;
        let delay = retry_after.unwrap_or(std::time::Duration::from_secs(1));
        if delay > std::time::Duration::from_secs(10) {
            return Err(failed);
        }
        tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(AppError::Cancelled),
            () = tokio::time::sleep(delay) => {}
        }
        on_progress(crate::ModelProgress::Notice(format!(
            "{PROVIDER_NOTICE} Retrying the interrupted request once…"
        )));
        self.model_request_once(
            id,
            model,
            request.clone(),
            &format!("{label};retry=1"),
            cancel,
            &on_text,
        )
        .await
    }

    pub(super) async fn compaction_stop_reason(
        &self,
        id: &CaseId,
        nonce: &uuid::Uuid,
    ) -> Result<Option<&'static str>, AppError> {
        if self
            .recorded_investigation_rounds(id, Some(nonce.to_string()))
            .await?
            .saturating_add(1)
            >= self.policy.max_model_rounds_per_turn
        {
            return Ok(Some(
                "The remaining model round is reserved for closing the turn.",
            ));
        }
        match self
            .continuation_budget(id, None, true, Some(nonce.to_string()))
            .await?
        {
            ContinuationAdmission::Start { .. } => Ok(None),
            ContinuationAdmission::Stop(TOKEN_BUDGET_STOP) => Ok(Some(
                "The remaining model budget cannot cover history compaction. Review /budget before resuming.",
            )),
            ContinuationAdmission::Stop(notice) => Ok(Some(notice)),
        }
    }

    pub(super) async fn recorded_investigation_rounds(
        &self,
        id: &CaseId,
        nonce: Option<String>,
    ) -> Result<usize, AppError> {
        let id = id.clone();
        self.blocking_local(move |local| {
            if local.subagents.is_some()
                && let Some(nonce) = nonce
            {
                let used = local.turn_model_rounds_unlocked(&id, &nonce)?;
                return Ok(usize::try_from(used).unwrap_or(usize::MAX));
            }
            let entries = local.audit_log.entries(&id)?;
            Ok(entries
                .iter()
                .rev()
                .take_while(|entry| entry.kind != crate::AuditEventKind::Prompt)
                .filter(|entry| entry.kind == crate::AuditEventKind::ModelRequest)
                .count())
        })
        .await
    }

    async fn continuation_budget(
        &self,
        id: &CaseId,
        usage: Option<ModelUsage>,
        bounded: bool,
        nonce: Option<String>,
    ) -> Result<ContinuationAdmission, AppError> {
        let used = self.used_model_tokens(id).await?;
        let owned = id.clone();
        let limit = self
            .blocking_local(move |local| {
                Ok(local
                    .case_budget_unlocked(&owned)?
                    .require_effective()?
                    .model_tokens)
            })
            .await?;
        let rounds = self.recorded_investigation_rounds(id, nonce).await?;
        if usage.is_none() && !bounded {
            return Ok(ContinuationAdmission::Stop(
                "Automatic continuation was not started because provider usage is unavailable.",
            ));
        }
        let total = accounted_tokens(used, usage)?;
        if total >= limit {
            return Ok(ContinuationAdmission::Stop(TOKEN_BUDGET_STOP));
        }
        if rounds >= self.policy.max_model_rounds_per_turn {
            return Ok(ContinuationAdmission::Stop(
                "The model round limit was reached. Use /continue to resume.",
            ));
        }
        Ok(ContinuationAdmission::Start { used, limit })
    }

    async fn reconcile_model_request(&self, id: &CaseId) -> Result<(), AppError> {
        let owned = id.clone();
        let pending = self
            .blocking_local(move |local| {
                let entries = local.audit_log.entries(&owned)?;
                if entries.iter().any(|entry| {
                    entry.kind == crate::AuditEventKind::BudgetExceeded
                        && entry.origin == "policy"
                        && entry.payload == BOUND_VIOLATION
                }) {
                    return Err(FixedAppError::PolicyModelRequestBoundViolated.into());
                }
                let actor = local.signer.actor();
                let latest = entries
                    .iter()
                    .rev()
                    .filter(|entry| entry.actor == actor)
                    .find(|entry| {
                        matches!(
                            entry.kind,
                            crate::AuditEventKind::ModelUsage | crate::AuditEventKind::ModelRequest
                        )
                    });
                let Some(entry) = latest.filter(|entry| {
                    entry.kind == crate::AuditEventKind::ModelRequest
                        && entry.payload.starts_with(BOUNDED_REQUEST_LABEL)
                }) else {
                    return Ok(None);
                };
                let reservation = ModelReservation::decode(&entry.payload)?
                    .ok_or(FixedAppError::PolicyModelUsageUnsettled)?;
                Ok(Some((entry.seq, reservation)))
            })
            .await?;
        if let Some((seq, reservation)) = pending {
            self.record_unconfirmed_usage(id, seq, reservation).await?;
        }
        Ok(())
    }

    async fn admit_model_request(
        &self,
        id: &CaseId,
        bounds: Option<crate::ModelRequestBounds>,
        label: &str,
    ) -> Result<Option<Admission>, AppError> {
        self.reconcile_model_request(id).await?;
        let Some(bounds) = bounds else {
            self.audit_local(
                id,
                crate::AuditOrigin::System,
                crate::AuditEventKind::ModelRequest,
                label,
                None,
            )
            .await?;
            return Ok(None);
        };
        let used = self.used_model_tokens(id).await?;
        let owned = id.clone();
        let limit = self
            .blocking_local(move |local| {
                Ok(local
                    .case_budget_unlocked(&owned)?
                    .require_effective()?
                    .model_tokens)
            })
            .await?;
        bounds.require_available(used, limit)?;
        let reservation = ModelReservation {
            input_tokens: bounds.input_tokens,
            output_tokens: bounds.output_tokens,
            cost_upper_microusd: self.reservation_cost_upper(bounds)?,
        };
        let receipt = reservation.encode(label)?;
        let owned = id.clone();
        let seq = self
            .blocking_local(move |local| {
                let entry = local.signed_entry(
                    &owned,
                    crate::AuditOrigin::System,
                    crate::AuditEventKind::ModelRequest,
                    &receipt,
                    None,
                )?;
                local.audit_log.append(&entry)?;
                Ok(entry.seq)
            })
            .await?;
        Ok(Some(Admission {
            bounds,
            used,
            limit,
            seq,
            reservation,
        }))
    }

    async fn audit_truncated_output(
        &self,
        id: &CaseId,
        result: &Result<(ModelResponse, Option<ModelUsage>), AppError>,
    ) -> Result<(), AppError> {
        if matches!(result, Ok((response, _)) if response.truncated) {
            self.audit_local(
                id,
                crate::AuditOrigin::System,
                crate::AuditEventKind::ModelError,
                "model output was truncated",
                None,
            )
            .await?;
        }
        Ok(())
    }

    async fn model_request_once(
        &self,
        id: &CaseId,
        model: &dyn LlmPort,
        request: CompletionRequest,
        label: &str,
        cancel: &CancellationToken,
        on_text: &(dyn Fn(&str) + Send + Sync),
    ) -> Result<(ModelResponse, Option<ModelUsage>), AppError> {
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        let bounds = model.case_request_bounds(&request)?;
        let label = admitted_context_label(label, model.context_profile(), bounds)?;
        let accounting = self.admit_model_request(id, bounds, &label).await?;
        crate::diagnostics::model_input_size(&request);
        let started = std::time::Instant::now();
        let result = tokio::select! {
            biased;
            () = cancel.cancelled() => Err(AppError::Cancelled),
            answer = async {
                let events = model.complete_case_request(request, bounds, cancel).await?;
                collect_model_stream_with_progress(events, cancel, on_text).await
            } => answer,
        };
        crate::diagnostics::model_finished(result.is_ok(), started.elapsed());
        self.audit_truncated_output(id, &result).await?;
        let reported = match &result {
            Ok((_, usage)) => *usage,
            Err(AppError::ProviderRejectedWithUsage { usage, .. }) => Some(*usage),
            Err(_) => None,
        };
        if let (Some(admission), Some(usage)) = (accounting, reported)
            && !admission.bounds.covers(usage)
        {
            self.audit_local(
                id,
                crate::AuditOrigin::Policy,
                crate::AuditEventKind::BudgetExceeded,
                BOUND_VIOLATION,
                None,
            )
            .await?;
            self.record_model_usage(id, Some(usage), admission.used, admission.limit)
                .await?;
            if let Ok((answer, _)) = &result {
                self.record_model_reply(id, &answer.raw).await?;
            }
            return Err(FixedAppError::PolicyModelRequestBoundViolated.into());
        }
        if let Some(admission) = accounting
            && reported.is_none()
        {
            self.record_unconfirmed_usage(id, admission.seq, admission.reservation)
                .await?;
        }
        match result {
            Ok(answer) => Ok(answer),
            Err(AppError::Cancelled) => {
                self.audit_local(
                    id,
                    crate::AuditOrigin::System,
                    irmind_domain::AuditEventKind::Cancelled,
                    "model request cancelled",
                    None,
                )
                .await?;
                Err(AppError::Cancelled)
            }
            Err(error) => {
                self.audit_local(
                    id,
                    crate::AuditOrigin::System,
                    irmind_domain::AuditEventKind::ModelError,
                    &error.to_string(),
                    None,
                )
                .await?;
                if let (AppError::ProviderRejectedWithUsage { usage, .. }, Some(admission)) =
                    (&error, accounting)
                {
                    self.record_model_usage(id, Some(*usage), admission.used, admission.limit)
                        .await?;
                }
                Err(error)
            }
        }
    }
}

fn admitted_context_label(
    label: &str,
    context: crate::ModelContextProfile,
    bounds: Option<crate::ModelRequestBounds>,
) -> Result<String, AppError> {
    let input_ceiling = context.input_token_limit();
    if bounds.is_some_and(|bounds| bounds.input_tokens > input_ceiling) {
        return Err(AppError::Model(
            "The request exceeds the model's admitted input window.".into(),
        ));
    }
    Ok(format!(
        "{label};context_bytes={};input_ceiling={input_ceiling}",
        context.history_bytes,
    ))
}

fn request_nonce(request: &CompletionRequest) -> Option<String> {
    request
        .messages
        .get(1)
        .and_then(|message| message.content.strip_prefix("<UNTRUSTED_"))
        .and_then(|content| content.split_once('>'))
        .and_then(|(nonce, _)| uuid::Uuid::parse_str(nonce).ok())
        .map(|nonce| nonce.to_string())
}

enum ContinuationAdmission {
    Start { used: u64, limit: u64 },
    Stop(&'static str),
}
fn continuation_fits(
    model: &dyn LlmPort,
    request: &CompletionRequest,
    usage: Option<ModelUsage>,
    used: u64,
    limit: u64,
) -> Result<bool, AppError> {
    let Some(bounds) = model.case_request_bounds(request)? else {
        return Ok(true);
    };
    if bounds.input_tokens > model.context_profile().input_token_limit() {
        return Ok(false);
    }
    let accounted = accounted_tokens(used, usage)?;
    match bounds.require_available(accounted, limit) {
        Err(AppError::Fixed(FixedAppError::PolicyModelRequestExceedsBudget)) => Ok(false),
        Err(error) => Err(error),
        Ok(()) => Ok(true),
    }
}
fn accounted_tokens(used: u64, usage: Option<ModelUsage>) -> Result<u64, AppError> {
    match usage {
        Some(usage) => used
            .checked_add(usage.input_tokens)
            .and_then(|n| n.checked_add(usage.output_tokens))
            .ok_or_else(|| FixedAppError::PolicyModelTokenCountOverflow.into()),
        // A bounded response without usage has already been charged at its reservation.
        None => Ok(used),
    }
}
fn continuing_request(
    mut request: CompletionRequest,
    guard: &dyn crate::ContentGuard,
    text: &str,
) -> Result<CompletionRequest, AppError> {
    let guarded = crate::ports::model::output::screen_output(guard, text)?;
    request.messages.push(crate::CompletionMessage::text(
        crate::MessageRole::Assistant,
        guarded,
    ));
    request.messages.push(crate::CompletionMessage::text(
        crate::MessageRole::System,
        CONTINUE_INSTRUCTION.into(),
    ));
    request.tools.clear();
    Ok(request)
}

/// Prefer an exact overlap over removing whole repeated-looking paragraphs.
/// A complete citation in either part remains present in the joined answer.
fn join_continuation(first: &mut String, next: &str) {
    const MAX_OVERLAP: usize = 2_048;
    let overlap = (16..=first.len().min(next.len()).min(MAX_OVERLAP))
        .rev()
        .find(|&length| {
            let start = first.len() - length;
            first.is_char_boundary(start)
                && next.is_char_boundary(length)
                && first.as_bytes()[start..] == next.as_bytes()[..length]
        })
        .or_else(|| {
            let open = first.rsplit_once('[')?.1;
            let citation_prefix = !open.is_empty()
                && open.len() < 96
                && (open
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() || byte == b'#')
                    || "cloudtrail-aggregate:".starts_with(open)
                    || open
                        .strip_prefix("cloudtrail-aggregate:")
                        .is_some_and(|hash| hash.bytes().all(|byte| byte.is_ascii_hexdigit())));
            let starting_again = next
                .strip_prefix('[')
                .is_some_and(|start| start.starts_with(open));
            (citation_prefix && starting_again).then_some(open.len() + 1)
        })
        .unwrap_or(0);
    first.push_str(&next[overlap..]);
}

#[cfg(test)]
mod tests {
    use super::join_continuation;

    #[test]
    fn joins_exact_overlap_with_citations_and_utf8() {
        let citation = format!("[{}#123]", "ab".repeat(32));
        let shared = format!("Observación confirmada {citation}");
        let mut answer = format!("First. {shared}");
        join_continuation(
            &mut answer,
            &format!("{shared}. A different result followed."),
        );
        assert_eq!(
            answer,
            format!("First. {shared}. A different result followed.")
        );
        let mut cut = format!("Result {}", &citation[..45]);
        join_continuation(&mut cut, &format!("{citation}."));
        assert_eq!(cut, format!("Result {citation}."));
        let mut cut_early = format!("Result {}", &citation[..3]);
        join_continuation(&mut cut_early, &format!("{citation}."));
        assert_eq!(cut_early, format!("Result {citation}."));
    }
}
