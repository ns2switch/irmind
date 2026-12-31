use crate::{
    Actor, AppError, AuditEventKind, AuditOrigin, CaseBudgetLimits, CaseBudgetStatus, CaseId,
    Engine, PolicyRules, SignedEntry,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BudgetChange {
    version: u8,
    previous: Option<CaseBudgetLimits>,
    limits: CaseBudgetLimits,
    organization: CaseBudgetLimits,
    increase_confirmed: bool,
}

impl Engine<'_> {
    pub fn with_case_budget_defaults(mut self, limits: CaseBudgetLimits) -> Result<Self, AppError> {
        limits.validate()?;
        self.case_budget_defaults = Some(limits);
        Ok(self)
    }
    pub fn new_case_budget_limits(&self) -> CaseBudgetLimits {
        self.case_budget_defaults
            .unwrap_or_default()
            .intersection(CaseBudgetLimits::from_policy(&self.policy))
    }
    pub(crate) fn case_creation_budget(
        &self,
        tokens: Option<u64>,
    ) -> Result<CaseBudgetLimits, AppError> {
        let mut budget = self.new_case_budget_limits();
        if let Some(tokens) = tokens {
            budget.model_tokens = tokens;
            budget.validate()?;
            if !budget.within(CaseBudgetLimits::from_policy(&self.policy)) {
                return Err(AppError::Policy(
                    "The case token allocation exceeds the organization ceiling.".into(),
                ));
            }
        }
        Ok(budget)
    }

    /// Show a conservative planning figure using the admitted maximum per
    /// request and the existing per-turn round cap. It is not a usage forecast.
    pub fn case_budget_guidance(
        &self,
        model: Option<&dyn crate::LlmPort>,
        tokens: Option<u64>,
    ) -> Result<String, AppError> {
        let default = self.new_case_budget_limits().model_tokens;
        let selected = self.case_creation_budget(tokens)?.model_tokens;
        let base = format!(
            "Default {default} tokens. Selected {selected} tokens. Organization ceiling {} tokens.",
            self.policy.max_model_tokens_per_case
        );
        let Some(model) = model else {
            return Ok(format!(
                "{base} Select a model to estimate question capacity."
            ));
        };
        let maximum_output = crate::ModelRequestBounds::output_limit(
            model.output_profile(),
            &crate::CompletionRequest {
                messages: Vec::new(),
                tools: Vec::new(),
            },
            true,
        )?;
        let maximum_request =
            model.context_profile().input_token_limit() + u64::from(maximum_output.get());
        let per_turn = maximum_request.saturating_mul(self.policy.max_model_rounds_per_turn as u64);
        let questions = selected.checked_div(per_turn).unwrap_or_default();
        let capacity = if questions == 0 {
            "The allocation may not cover one question at maximum request sizes.".to_owned()
        } else {
            format!("At maximum request sizes, this covers {questions} complete questions.")
        };
        Ok(format!(
            "{base} {capacity} Actual usage depends on evidence and follow-up requests."
        ))
    }

    pub fn case_budget(&self, id: &CaseId) -> Result<CaseBudgetStatus, AppError> {
        let _lock = self.repo.lock_case(id)?;
        Ok(self
            .verified_case_unlocked(id, &crate::CancellationToken::new())?
            .budget)
    }
    pub(crate) fn case_budget_unlocked(&self, id: &CaseId) -> Result<CaseBudgetStatus, AppError> {
        budget_status(&self.audit_log.entries(id)?, &self.policy)
    }
    pub fn change_case_budget(
        &self,
        id: &CaseId,
        limits: CaseBudgetLimits,
        confirmed: bool,
    ) -> Result<bool, AppError> {
        self.require_attended_analyst("change case limits")?;
        limits.validate()?;
        let _lock = self.repo.lock_case(id)?;
        self.verify_unlocked(id)?;
        if self.repo.get_case(id)?.sealed {
            return Err(AppError::Sealed);
        }
        let status = self.case_budget_unlocked(id)?;
        if !limits.within(status.organization) {
            return Err(AppError::Policy("case limits exceed the organization ceiling; change policy.toml through the organization administrator".into()));
        }
        let held = self.subagent_holds_unlocked(id)?;
        let committed = crate::subagents::SubagentResources {
            tokens: status.usage.model_tokens,
            calls: status.usage.tool_calls,
            cloud_bytes: status.usage.cloud_bytes,
            rounds: 0,
        }
        .checked_add(held)
        .map_err(|_| AppError::InvalidChain(0))?;
        if committed.tokens > limits.model_tokens
            || committed.calls > limits.tool_calls
            || committed.cloud_bytes > limits.cloud_bytes
        {
            return Err(AppError::Policy(
                "case limits cannot be reduced below recorded consumption".into(),
            ));
        }
        if status.allocated.is_none_or(|old| limits.increases(old)) && !confirmed {
            return Err(AppError::Policy(
                "increasing case limits requires explicit analyst confirmation and signature"
                    .into(),
            ));
        }
        if Some(limits) == status.allocated {
            return Ok(false);
        }
        let payload = serde_json::to_string(&BudgetChange {
            version: 1,
            previous: status.allocated,
            limits,
            organization: status.organization,
            increase_confirmed: confirmed,
        })
        .map_err(|_| AppError::Policy("case budget cannot be encoded".into()))?;
        self.audit(
            id,
            AuditOrigin::Analyst,
            AuditEventKind::CaseBudgetChanged,
            &payload,
            None,
        )?;
        Ok(true)
    }
    pub(crate) fn policy_for_case_unlocked(&self, id: &CaseId) -> Result<PolicyRules, AppError> {
        let limits = self.case_budget_unlocked(id)?.require_effective()?;
        let mut policy = self.policy.clone();
        policy.max_model_tokens_per_case = limits.model_tokens;
        policy.max_tool_calls_per_case = usize::try_from(limits.tool_calls)
            .map_err(|_| AppError::Policy("invalid case call limit".into()))?;
        // Cloud reservations enforce the case allocation separately. Keep the
        // organization's per-read/total relationship valid in this policy view.
        policy
            .validate()
            .map_err(|_| AppError::Policy("invalid effective case policy".into()))?;
        Ok(policy)
    }
}

/// Summarizes an authenticated current-format chain; signature verification is the caller's responsibility.
pub fn budget_status(
    entries: &[SignedEntry],
    organization: &PolicyRules,
) -> Result<CaseBudgetStatus, AppError> {
    let mut replay = BudgetReplay::default();
    for entry in entries {
        replay.accept(entry)?;
    }
    replay.status(organization)
}

/// Streaming replay of authenticated allocation and usage records.
#[derive(Default)]
pub(crate) struct BudgetReplay {
    allocated: Option<CaseBudgetLimits>,
    ledger: crate::case_budget::UsageAccumulator,
    checkpoint: [u8; 32],
}
impl BudgetReplay {
    pub(crate) fn accept(&mut self, entry: &SignedEntry) -> Result<(), AppError> {
        if self.allocated.is_none() {
            let created = super::current_case_creation(entry)?;
            if entry.kind != AuditEventKind::CaseCreated || entry.actor != Actor::Analyst {
                return Err(AppError::InvalidChain(entry.seq));
            }
            created.budget.validate()?;
            self.allocated = Some(created.budget);
            self.checkpoint = entry.hash;
            return Ok(());
        }
        if entry.kind != AuditEventKind::CaseBudgetChanged {
            return self.ledger.push(entry);
        }
        let change: BudgetChange =
            serde_json::from_str(&entry.payload).map_err(|_| AppError::InvalidChain(entry.seq))?;
        if entry.actor != Actor::Analyst
            || change.version != 1
            || serde_json::to_string(&change).ok().as_deref() != Some(entry.payload.as_str())
            || change.previous != self.allocated
            || change.limits.validate().is_err()
            || change.organization.validate().is_err()
            || !change.limits.within(change.organization)
            || !self.ledger.finish().fits(change.limits)
            || (self
                .allocated
                .is_none_or(|old| change.limits.increases(old))
                && !change.increase_confirmed)
        {
            return Err(AppError::InvalidChain(entry.seq));
        }
        self.allocated = Some(change.limits);
        self.checkpoint = entry.hash;
        Ok(())
    }
    pub(crate) fn status(&self, organization: &PolicyRules) -> Result<CaseBudgetStatus, AppError> {
        let allocated = self.allocated.ok_or(AppError::InvalidChain(0))?;
        let ceiling = CaseBudgetLimits::from_policy(organization);
        Ok(CaseBudgetStatus {
            allocated: Some(allocated),
            organization: ceiling,
            effective: Some(allocated.intersection(ceiling)),
            usage: self.ledger.finish(),
        })
    }
    pub(crate) const fn checkpoint(&self) -> [u8; 32] {
        self.checkpoint
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    #[test]
    fn case_budget_receipt_has_canonical_current_format_golden_bytes() {
        let limits = CaseBudgetLimits::default();
        let change = BudgetChange {
            version: 1,
            previous: Some(limits),
            limits: CaseBudgetLimits {
                model_tokens: 3_000_000,
                tool_calls: 2_000,
                ..limits
            },
            organization: CaseBudgetLimits {
                model_tokens: 10_000_000,
                tool_calls: 10_000,
                cloud_bytes: 10_995_116_277_760,
            },
            increase_confirmed: true,
        };
        let encoded = serde_json::to_string(&change).unwrap();
        assert_eq!(
            encoded,
            include_str!("../../tests/fixtures/case-budget-v1.json")
        );
        assert_eq!(
            crate::hex(&crate::sha256(encoded.as_bytes())),
            include_str!("../../tests/fixtures/case-budget-v1.sha256").trim()
        );
        let initial = BudgetChange {
            previous: None,
            limits: CaseBudgetLimits::default(),
            ..change
        };
        let initial = serde_json::to_string(&initial).unwrap();
        assert_eq!(
            initial,
            include_str!("../../tests/fixtures/case-budget-initial-v1.json")
        );
        assert_eq!(
            crate::hex(&crate::sha256(initial.as_bytes())),
            include_str!("../../tests/fixtures/case-budget-initial-v1.sha256").trim()
        );
    }
}
