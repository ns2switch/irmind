use crate::ports::model::InputTokenEstimate;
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
pub(super) const COMPACTION_REQUEST: &str = "conversation compaction";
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
        let first_bounds = model.case_request_bounds(&request)?;
        let first_bytes = first_bounds.and_then(|bounds| bounds.serialized_bytes(&request));
        let (used, limit) = match self
            .continuation_budget(id, usage, first_bounds.is_some(), nonce)
            .await?
        {
            ContinuationAdmission::Start { used, limit } => (used, limit),
            ContinuationAdmission::Stop(hint) => {
                first.text.push_str("\n\n");
                first.text.push_str(hint);
                return Ok((first, usage));
            }
        };
        let next = continuing_request(request, self.guard.as_ref(), &first.text)?;
        let ratio = self
            .continuation_token_estimate(id, model, usage.zip(first_bytes))
            .await?;
        if !continuation_fits(model, &next, usage, used, limit, ratio)? {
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
        self.check_continuation_reply(id, &second, second_usage, limit)
            .await?;
        append_continuation(&mut first.text, &second);
        first.raw = second.raw;
        first.calls.clear();
        first.truncated = second.truncated;
        // The first usage/reply is already committed; callers commit the second.
        Ok((first, second_usage))
    }

    async fn check_continuation_reply(
        &self,
        id: &CaseId,
        second: &ModelResponse,
        second_usage: Option<ModelUsage>,
        limit: u64,
    ) -> Result<(), AppError> {
        if !second.calls.is_empty() {
            self.record_model_reply(id, &second.raw).await?;
            let used = self.used_model_tokens(id).await?;
            self.record_model_usage(id, second_usage, used, limit)
                .await?;
            return Err(AppError::Model(
                "provider returned tools during a tool-free continuation".into(),
            ));
        }
        Ok(())
    }

    async fn continuation_token_estimate(
        &self,
        id: &CaseId,
        model: &dyn LlmPort,
        observed: Option<(ModelUsage, u64)>,
    ) -> Result<InputTokenEstimate, AppError> {
        let profile = model.context_profile();
        let mut ratio = self.case_input_token_estimate(id, profile).await?;
        if profile.provider.is_some()
            && let Some((usage, bytes)) = observed
        {
            ratio.observe(usage.input_tokens, bytes);
        }
        Ok(ratio)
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
        let Some(bounds) = request_bounds(model, request, label)? else {
            return Err(failed);
        };
        let ContinuationAdmission::Start { used, limit } = self
            .continuation_budget(id, None, true, nonce.clone())
            .await?
        else {
            return Err(failed);
        };
        if (!request.tools.is_empty() || label.starts_with(COMPACTION_REQUEST))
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

    pub(super) async fn case_input_token_estimate(
        &self,
        id: &CaseId,
        context: crate::ModelContextProfile,
    ) -> Result<InputTokenEstimate, AppError> {
        if context.provider.is_none() {
            return Ok(InputTokenEstimate::BYTE_FOR_BYTE);
        }
        let id = id.clone();
        self.blocking_local(move |local| {
            let entries = local.audit_log.entries(&id)?;
            let mut estimate = InputTokenEstimate::TWO_BYTES;
            let mut pending = std::collections::BTreeMap::new();
            for entry in entries {
                match entry.kind {
                    crate::AuditEventKind::ModelRequest => {
                        let actor = entry.actor.as_storage();
                        if let Some(bytes) = recorded_request_bytes(&entry.payload)? {
                            pending.insert(actor, bytes);
                        } else {
                            pending.remove(&actor);
                        }
                    }
                    crate::AuditEventKind::ModelUsage => {
                        if let Some(bytes) = pending.remove(&entry.actor.as_storage()) {
                            let usage: crate::UsageEvent = serde_json::from_str(&entry.payload)
                                .map_err(|_| AppError::InvalidChain(entry.seq))?;
                            if usage.unconfirmed_request.is_none() {
                                estimate.observe(usage.input_tokens, bytes);
                            }
                        }
                    }
                    _ => {}
                }
            }
            Ok(estimate)
        })
        .await
    }

    async fn record_missing_usage(
        &self,
        id: &CaseId,
        accounting: Option<Admission>,
        reported: Option<ModelUsage>,
    ) -> Result<(), AppError> {
        if let Some(admission) = accounting
            && reported.is_none()
        {
            self.record_unconfirmed_usage(id, admission.seq, admission.reservation)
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
        let summary = label.starts_with(COMPACTION_REQUEST);
        let bounds = request_bounds(model, &request, label)?;
        let context = model.context_profile();
        let ratio = self.case_input_token_estimate(id, context).await?;
        let label = admitted_context_label(label, context, bounds, ratio, &request)?;
        let accounting = self.admit_model_request(id, bounds, &label).await?;
        crate::diagnostics::model_input_size(&request);
        let started = std::time::Instant::now();
        let result = tokio::select! {
            biased;
            () = cancel.cancelled() => Err(AppError::Cancelled),
            answer = collect_case_response(model, request, bounds, summary, cancel, on_text) => answer,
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
        self.record_missing_usage(id, accounting, reported).await?;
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

async fn collect_case_response(
    model: &dyn LlmPort,
    request: CompletionRequest,
    bounds: Option<crate::ModelRequestBounds>,
    summary: bool,
    cancel: &CancellationToken,
    on_text: &(dyn Fn(&str) + Send + Sync),
) -> Result<(ModelResponse, Option<ModelUsage>), AppError> {
    let events = if summary {
        model.complete_case_summary(request, bounds, cancel).await?
    } else {
        model.complete_case_request(request, bounds, cancel).await?
    };
    collect_model_stream_with_progress(events, cancel, on_text).await
}

fn request_bounds(
    model: &dyn LlmPort,
    request: &CompletionRequest,
    label: &str,
) -> Result<Option<crate::ModelRequestBounds>, AppError> {
    if label.starts_with(COMPACTION_REQUEST) {
        model.case_summary_bounds(request)
    } else {
        model.case_request_bounds(request)
    }
}

fn append_continuation(text: &mut String, second: &ModelResponse) {
    join_continuation(text, &second.text);
    text.push_str("\n\n[");
    text.push_str(PROVIDER_NOTICE);
    text.push_str(" Continued automatically once.]");
    if second.truncated {
        text.push_str("\n\n[The continuation was also cut off. Sections and citations absent from the received text remain unanswered.]");
    }
}

fn admitted_context_label(
    label: &str,
    context: crate::ModelContextProfile,
    bounds: Option<crate::ModelRequestBounds>,
    ratio: InputTokenEstimate,
    request: &CompletionRequest,
) -> Result<String, AppError> {
    let input_ceiling = context.request_limit(ratio, 100);
    if bounds.is_some_and(|bounds| bounds.input_tokens > input_ceiling) {
        return Err(AppError::Model(
            "The request exceeds the model's admitted input window.".into(),
        ));
    }
    let wire = bounds.and_then(|value| value.serialized_bytes(request));
    let hint = format!(
        "{label};context_bytes={};input_ceiling={input_ceiling}",
        context.history_bytes
    );
    Ok(wire.map_or_else(
        || hint.clone(),
        |bytes| format!("{hint};wire_bytes={bytes}"),
    ))
}

fn recorded_request_bytes(payload: &str) -> Result<Option<u64>, AppError> {
    let Some(reservation) = ModelReservation::decode(payload)? else {
        return Ok(None);
    };
    Ok(payload
        .rsplit_once(";wire_bytes=")
        .and_then(|(_, value)| value.parse::<u64>().ok())
        .filter(|value| *value > 0 && *value <= reservation.input_tokens))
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
    ratio: InputTokenEstimate,
) -> Result<bool, AppError> {
    let Some(bounds) = model.case_request_bounds(request)? else {
        return Ok(true);
    };
    if bounds.input_tokens > model.context_profile().request_limit(ratio, 100) {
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
