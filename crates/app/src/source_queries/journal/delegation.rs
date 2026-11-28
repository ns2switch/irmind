//! Replay the scan and retention shares alongside the ordinary task ledger.
use super::{ChildSourceQueryV1, SubagentDigest, decode_subagent_record};
use crate::source_queries::{SourceQueryBroker, admission::verify_entry};
use crate::subagents::{
    ReservationAction, SubagentPlanApprovalV1, SubagentPlanDecision, SubagentPlanV2,
    SubagentRecord, SubagentReservationV1,
};
use crate::{Actor, AppError, AuditEventKind, CaseScope, SignedEntry, Verifier};
use std::collections::BTreeMap;

#[derive(Default)]
pub(super) struct Delegations(BTreeMap<SubagentDigest, Delegation>);

#[derive(PartialEq, Eq)]
enum State {
    Prepared,
    Held { needs_consent: bool },
    Approved,
    Declined,
    Started,
    Closed,
}

struct Delegation {
    plan: SubagentPlanV2,
    state: State,
}

impl Delegations {
    pub(super) fn accept(
        &mut self,
        entry: &SignedEntry,
        broker: &mut SourceQueryBroker,
        verifier: &dyn Verifier,
    ) -> Result<(), AppError> {
        let invalid = || AppError::InvalidChain(entry.seq);
        match entry.kind {
            AuditEventKind::SubagentPlanV2 => {
                let plan: SubagentPlanV2 = decode_subagent_record(entry).map_err(|_| invalid())?;
                if !plan.query_resources.is_empty() {
                    if !matches!(entry.actor, Actor::Agent(_)) {
                        return Err(invalid());
                    }
                    verify_entry(entry, broker.case(), entry.kind, &entry.actor, verifier)?;
                    let key = plan.identity().map_err(|_| invalid())?;
                    if self
                        .0
                        .insert(
                            key,
                            Delegation {
                                plan,
                                state: State::Prepared,
                            },
                        )
                        .is_some()
                    {
                        return Err(invalid());
                    }
                }
            }
            AuditEventKind::SubagentPlanApprovalV1 => {
                let approval: SubagentPlanApprovalV1 =
                    decode_subagent_record(entry).map_err(|_| invalid())?;
                if let Some(current) = self.0.get_mut(&approval.plan_sha256) {
                    verify_entry(entry, broker.case(), entry.kind, &Actor::Analyst, verifier)?;
                    if !matches!(current.state, State::Held { .. })
                        || !approval.matches(&current.plan).map_err(|_| invalid())?
                        || entry.at >= current.plan.deadline_at
                    {
                        return Err(invalid());
                    }
                    current.state = match approval.decision {
                        SubagentPlanDecision::Approve => State::Approved,
                        SubagentPlanDecision::Cancel => State::Declined,
                    };
                }
            }
            AuditEventKind::SubagentReservationV1 => {
                let receipt: SubagentReservationV1 =
                    decode_subagent_record(entry).map_err(|_| invalid())?;
                if let Some(current) = self.0.get_mut(&receipt.plan_sha256) {
                    if !matches!(entry.actor, Actor::Agent(_)) {
                        return Err(invalid());
                    }
                    verify_entry(entry, broker.case(), entry.kind, &entry.actor, verifier)?;
                    receipt
                        .validate_against(&current.plan)
                        .map_err(|_| invalid())?;
                    current
                        .transition(&receipt, broker)
                        .map_err(|_| invalid())?;
                }
            }
            _ => return Err(invalid()),
        }
        Ok(())
    }

    pub(super) fn scope(
        &self,
        binding: &ChildSourceQueryV1,
        at: u64,
    ) -> Result<CaseScope, AppError> {
        let invalid = || crate::source_queries::SourceQueryError::Subagent;
        let active = self
            .0
            .get(&binding.plan)
            .filter(|plan| plan.state == State::Started)
            .ok_or_else(invalid)?;
        let share = active
            .plan
            .query_resources
            .iter()
            .find(|share| share.task_id == binding.task_id)
            .ok_or_else(invalid)?;
        let task = active
            .plan
            .tasks
            .iter()
            .find(|task| task.task_id == binding.task_id)
            .ok_or_else(invalid)?;
        if at >= task.deadline_at
            || task.source_set_sha256 != binding.source_set
            || active.plan.budget_checkpoint_sha256 != binding.budget_checkpoint
            || share.sources.binary_search(&binding.source_id).is_err()
        {
            return Err(invalid().into());
        }
        CaseScope::parse(&share.scope).map_err(|_| invalid().into())
    }
}

impl Delegation {
    fn transition(
        &mut self,
        receipt: &SubagentReservationV1,
        broker: &mut SourceQueryBroker,
    ) -> Result<(), AppError> {
        use ReservationAction as Action;
        let invalid = || crate::source_queries::SourceQueryError::Subagent;
        self.state = match receipt.action {
            Action::HoldPreview if self.state == State::Prepared => {
                let remaining = broker.remaining()?;
                let needs_consent = self
                    .plan
                    .requires_query_consent(remaining)
                    .map_err(|_| invalid())?;
                broker.hold_delegation(&self.plan)?;
                State::Held { needs_consent }
            }
            Action::StartPlan
                if matches!(
                    self.state,
                    State::Approved
                        | State::Held {
                            needs_consent: false
                        }
                ) =>
            {
                broker.start_delegation(receipt.plan_sha256);
                State::Started
            }
            Action::ReleasePlan if self.state == State::Started => {
                broker.release_delegation(receipt.plan_sha256)?;
                State::Closed
            }
            Action::ExpirePreview
                if matches!(
                    self.state,
                    State::Held { .. } | State::Approved | State::Declined
                ) =>
            {
                broker.release_delegation(receipt.plan_sha256)?;
                State::Closed
            }
            Action::ReserveRequest | Action::SettleRequest => return Ok(()),
            _ => return Err(invalid().into()),
        };
        Ok(())
    }
}
