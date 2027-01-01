use super::{TurnContext, tool_feedback_message};
use crate::{
    AppError, AuditEventKind, AuditOrigin, CancellationToken, Case, CompletionMessage, Engine,
    LlmPort, ModelProgress, ModelToolCall, Tool, TurnToolOutcome, dispatch::ToolFeedback,
};

pub(super) struct PresentedCall<'a> {
    call: &'a ModelToolCall,
    id: [u8; 16],
}

pub(super) fn present_calls<'a>(
    calls: &'a [ModelToolCall],
    progress: &(dyn Fn(ModelProgress) + Send + Sync),
) -> Vec<PresentedCall<'a>> {
    calls
        .iter()
        .map(|call| {
            let id = uuid::Uuid::new_v4().into_bytes();
            let proposal = call.proposal();
            let tool = proposal.tool.as_str();
            let argument = proposal.args.values().next().map_or("", String::as_str);
            let argument = crate::ports::model::output::utf8_prefix(argument, 120);
            let label = format!("{}({argument})", tool.replace('_', " "));
            progress(ModelProgress::ToolProposed { id, tool, label });
            PresentedCall { call, id }
        })
        .collect()
}

#[derive(Clone, Copy)]
pub(super) enum Stop {
    Error,
    Cancelled,
    Limit,
}

impl Stop {
    fn reason(self) -> &'static str {
        match self {
            Self::Error => "turn interrupted before dispatch",
            Self::Cancelled => "turn cancelled before dispatch",
            Self::Limit => "case or turn limit reached before dispatch",
        }
    }

    fn outcome(self) -> TurnToolOutcome {
        match self {
            Self::Cancelled => TurnToolOutcome::Cancelled,
            _ => TurnToolOutcome::NotExecuted(self.reason()),
        }
    }
}

impl Engine<'_> {
    pub(super) async fn dispatch_model_calls(
        &self,
        case: &Case,
        model: &dyn LlmPort,
        turn: &mut TurnContext,
        calls: Vec<ModelToolCall>,
        cancel: &CancellationToken,
        progress: &(dyn Fn(ModelProgress) + Send + Sync),
    ) -> Result<(), AppError> {
        let mut ids = std::collections::HashSet::new();
        if calls.iter().any(|call| !ids.insert(call.id())) {
            return Err(AppError::Model("duplicate tool call ID".into()));
        }
        let presented = present_calls(&calls, progress);
        let mut delegated = None;
        for (index, item) in presented.iter().enumerate() {
            if cancel.is_cancelled() {
                self.close_unexecuted(case, turn, &presented[index..], Stop::Cancelled, progress)
                    .await?;
                return Err(AppError::Cancelled);
            }
            let id = case.id.clone();
            let used = self
                .blocking_local(move |local| local.completed_calls_unlocked(&id))
                .await;
            let used = match used {
                Ok(used) => used,
                Err(error) => {
                    self.close_unexecuted(case, turn, &presented[index..], Stop::Error, progress)
                        .await?;
                    return Err(crate::dispatch::public_tool_error(error));
                }
            };
            if turn.cloud_limit_reached || used as u64 >= turn.budget.tool_calls {
                self.close_unexecuted(case, turn, &presented[index..], Stop::Limit, progress)
                    .await?;
                for pending in &presented[index..] {
                    add_feedback(
                        turn,
                        pending.call,
                        &ToolFeedback::from(Stop::Limit.reason()),
                    );
                }
                break;
            }
            let feedback = if item.call.proposal().tool == Tool::DelegateTask {
                if let Some(text) = &delegated {
                    Ok(ToolFeedback::from(String::clone(text)))
                } else {
                    self.delegate_turn_plan(case, model, turn, &calls, cancel)
                        .await
                        .map(|text| {
                            delegated = Some(text.clone());
                            text.into()
                        })
                }
            } else {
                self.dispatch_turn_call(case, turn, item.call, cancel).await
            };
            let feedback = match feedback {
                Ok(feedback) => feedback,
                Err(error) => {
                    let stop = if matches!(error, AppError::Cancelled) {
                        Stop::Cancelled
                    } else {
                        Stop::Error
                    };
                    progress(ModelProgress::ToolFinished {
                        id: item.id,
                        outcome: match stop {
                            Stop::Cancelled => TurnToolOutcome::Cancelled,
                            _ => TurnToolOutcome::Failed("the turn stopped during this call"),
                        },
                    });
                    self.close_unexecuted(case, turn, &presented[index + 1..], stop, progress)
                        .await?;
                    return Err(crate::dispatch::public_tool_error(error));
                }
            };
            progress(ModelProgress::ToolFinished {
                id: item.id,
                outcome: feedback.outcome.clone(),
            });
            add_feedback(turn, item.call, &feedback);
        }
        self.refresh_skill_tools(turn)
    }

    async fn dispatch_turn_call(
        &self,
        case: &Case,
        turn: &mut TurnContext,
        call: &ModelToolCall,
        cancel: &CancellationToken,
    ) -> Result<ToolFeedback, AppError> {
        let proposal = call.proposal();
        if proposal.tool == Tool::SkillRead {
            return self
                .read_turn_skill(case, turn, call, cancel)
                .await
                .map(Into::into);
        }
        if !self.skill_call_declared(case, turn, proposal).await? {
            return Ok(ToolFeedback::policy_notice(
                "denied: tool is not declared by the active skill".into(),
                "tool not declared by the active skill",
            ));
        }
        let key = format!(
            "{}:{}",
            proposal.tool.as_str(),
            serde_json::to_string(&proposal.args)
                .map_err(|_| AppError::Model("cannot encode tool arguments".into()))?
        );
        if let Some(previous) = turn.previous.get(&key) {
            let mut cached = previous.clone();
            cached.text = format!("Repeated call; cached result: {}", cached.text);
            cached.outcome = TurnToolOutcome::NotExecuted("reused earlier tool result");
            return Ok(cached);
        }
        let feedback = match self
            .execute_turn_proposal(case, turn, proposal.clone(), cancel)
            .await
        {
            Err(error @ AppError::CloudTransferLimit { .. }) => {
                turn.cloud_limit_reached = true;
                ToolFeedback::policy_notice(error.to_string(), "case cloud transfer limit")
            }
            other => other?,
        };
        turn.previous.insert(key, feedback.clone());
        Ok(feedback)
    }

    pub(super) async fn close_unexecuted(
        &self,
        case: &Case,
        turn: &TurnContext,
        calls: &[PresentedCall<'_>],
        stop: Stop,
        progress: &(dyn Fn(ModelProgress) + Send + Sync),
    ) -> Result<(), AppError> {
        if calls.is_empty() {
            return Ok(());
        }
        for item in calls {
            progress(ModelProgress::ToolFinished {
                id: item.id,
                outcome: stop.outcome(),
            });
        }
        if turn
            .case_lock
            .lock()
            .map_err(|_| AppError::InvalidChain(0))?
            .is_none()
        {
            // A failed lock reacquisition must never append an audit event.
            return Ok(());
        }
        let id = case.id.clone();
        let events: Vec<_> = calls
            .iter()
            .map(|item| {
                (
                    AuditOrigin::System,
                    AuditEventKind::Cancelled,
                    format!("{}: {}", item.call.proposal().tool.as_str(), stop.reason()),
                )
            })
            .collect();
        self.blocking_local(move |local| {
            if matches!(stop, Stop::Error) {
                // A failed read can be a custody failure. Never sign onto an
                // unauthenticated chain, even for an unexecuted call.
                local.verify_unlocked(&id)?;
            }
            local.audit_batch(&id, &events)
        })
        .await
    }
}

fn add_feedback(turn: &mut TurnContext, call: &ModelToolCall, feedback: &ToolFeedback) {
    turn.compaction.work.record(call, feedback);
    if call.proposal().tool == Tool::CloudTrailAggregate
        && matches!(feedback.outcome, TurnToolOutcome::Completed(Some(_)))
        && let Some((_, body)) = feedback.text.split_once('\n')
        && let Ok(result) = serde_json::from_str::<serde_json::Value>(body)
        && let Some(citation) = result["citations"]
            .get(0)
            .and_then(serde_json::Value::as_str)
        && let Some(hash) = crate::citation_support::aggregate_citation_hash(citation)
        && result["content_sha256"].as_str() == Some(hash)
    {
        turn.aggregate_results
            .push((call.id().to_owned(), hash.to_owned()));
    }
    turn.messages.push(CompletionMessage::tool_result(
        call.id().to_owned(),
        tool_feedback_message(feedback, &turn.nonce),
    ));
}
