//! Link the authenticated case plan to the signed proposal in its task branch.
use super::{SubagentDigest, SubagentJournal, SubagentRecord, SubagentRecordError, decode_entry};
use crate::source_queries::{SourceQueryPlanV1, SourceQueryReservationV1, SourceQueryV1};
use crate::subagents::{
    CheckedBranchChunk, ChildSourceQueryV1, SubagentBranchPayload, SubagentCheckpointV1,
};
use crate::{AuditEventKind, CaseScope, SignedEntry, Tool};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub(super) struct ChildQueries {
    pending: Option<(SourceQueryPlanV1, [u8; 32])>,
    plans: BTreeMap<SubagentDigest, Query>,
    reservations: BTreeMap<String, SubagentDigest>,
    captures: BTreeMap<SubagentDigest, ChildCapture>,
    checkpoints: BTreeMap<SubagentDigest, SubagentDigest>,
    proposals: BTreeSet<SubagentDigest>,
}
struct Query {
    plan: SourceQueryPlanV1,
    binding: ChildSourceQueryV1,
}

struct ChildCapture {
    reservation: String,
    query: SubagentDigest,
    settled: bool,
}

impl SubagentJournal {
    pub(super) fn observe_child_query(
        &mut self,
        entry: &SignedEntry,
    ) -> Result<(), SubagentRecordError> {
        if let Some((plan, hash)) = self.child_queries.pending.take() {
            return self.accept_child_query_binding(entry, plan, hash);
        }
        match entry.kind {
            AuditEventKind::SourceQueryPlanV1 => {
                let plan = SourceQueryPlanV1::decode(entry.payload.as_bytes())
                    .map_err(|_| SubagentRecordError)?;
                if plan.task_id().is_some() {
                    if self.agent.as_ref() != Some(&entry.actor) || entry.evidence.is_some() {
                        return Err(SubagentRecordError);
                    }
                    self.child_queries.pending = Some((plan, entry.hash));
                }
            }
            AuditEventKind::ChildSourceQueryV1 => return Err(SubagentRecordError),
            AuditEventKind::SourceQueryApprovalV1 => {
                let approval =
                    crate::source_queries::SourceQueryApprovalV1::decode(entry.payload.as_bytes())
                        .map_err(|_| SubagentRecordError)?;
                let id = SubagentDigest::parse(approval.plan())?;
                if let Some(query) = self.child_queries.plans.get(&id) {
                    self.check_child_query_plan(&query.binding, &query.plan, entry.at)?;
                }
            }
            AuditEventKind::SourceQueryReservationV1 => {
                let receipt = SourceQueryReservationV1::decode(entry.payload.as_bytes())
                    .map_err(|_| SubagentRecordError)?;
                let id = SubagentDigest::parse(receipt.plan())?;
                if let Some(query) = self.child_queries.plans.get(&id) {
                    self.check_child_query_plan(&query.binding, &query.plan, entry.at)?;
                    self.child_queries
                        .reservations
                        .insert(receipt.content_id().map_err(|_| SubagentRecordError)?, id);
                }
            }
            AuditEventKind::SourceQueryResultV1 => {
                let receipt =
                    crate::source_queries::SourceQueryResultV1::decode(entry.payload.as_bytes())
                        .map_err(|_| SubagentRecordError)?;
                if let Some(&query) = self.child_queries.reservations.get(receipt.reservation()) {
                    let capture = SubagentDigest::parse(receipt.capture_identity().0)?;
                    if self
                        .child_queries
                        .captures
                        .insert(
                            capture,
                            ChildCapture {
                                reservation: receipt.reservation().into(),
                                query,
                                settled: false,
                            },
                        )
                        .is_some()
                    {
                        return Err(SubagentRecordError);
                    }
                }
            }
            AuditEventKind::SourceQuerySettlementV1 => {
                let receipt = crate::source_queries::SourceQuerySettlementV1::decode(
                    entry.payload.as_bytes(),
                )
                .map_err(|_| SubagentRecordError)?;
                for capture in self.child_queries.captures.values_mut() {
                    if capture.reservation == receipt.reservation() {
                        capture.settled = true;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn accept_child_query_binding(
        &mut self,
        entry: &SignedEntry,
        plan: SourceQueryPlanV1,
        hash: [u8; 32],
    ) -> Result<(), SubagentRecordError> {
        if entry.kind != AuditEventKind::ChildSourceQueryV1 || entry.prev != hash {
            return Err(SubagentRecordError);
        }
        let binding: ChildSourceQueryV1 = decode_entry(entry)?;
        self.check_child_query_plan(&binding, &plan, entry.at)?;
        self.verify_query_tool_reservation(&binding, entry.seq)?;
        if !self.child_queries.proposals.insert(binding.branch_proposal)
            || self
                .child_queries
                .checkpoints
                .insert(binding.checkpoint, binding.query_plan)
                .is_some()
        {
            return Err(SubagentRecordError);
        }
        self.child_queries
            .plans
            .insert(binding.query_plan, Query { plan, binding });
        Ok(())
    }
    fn verify_query_tool_reservation(
        &self,
        binding: &ChildSourceQueryV1,
        plan_sequence: u64,
    ) -> Result<(), SubagentRecordError> {
        let decision = self
            .request_dispatches
            .get(&binding.branch_proposal)
            .ok_or(SubagentRecordError)?;
        let accounted = self.accounting.get(decision).ok_or(SubagentRecordError)?;
        let attribution = accounted.attribution.as_ref().ok_or(SubagentRecordError)?;
        let checkpoint = *self
            .checkpoint_sequences
            .get(&binding.checkpoint)
            .ok_or(SubagentRecordError)?;
        let ledger = self.plans.get(&binding.plan).ok_or(SubagentRecordError)?;
        let (request, admitted) = ledger.request_by_identity(attribution.reservation_sha256)?;
        if attribution.tool != Tool::SourceQuery.as_str()
            || attribution.task_id != binding.task_id
            || attribution.source_set_sha256 != binding.source_set
            || request.task_id != Some(binding.task_id)
            || request.purpose != crate::subagents::ReservationPurpose::Tool
            || request.cause_sha256 != binding.checkpoint
            || admitted <= checkpoint
            || accounted.seq <= admitted
            || accounted.seq >= plan_sequence
        {
            return Err(SubagentRecordError);
        }
        Ok(())
    }

    pub(in crate::subagents) fn preflight_child_query(
        &self,
        binding: &ChildSourceQueryV1,
        now: u64,
    ) -> Result<CaseScope, SubagentRecordError> {
        let scope = self.check_child_query_owner(binding, now)?;
        self.verify_query_tool_reservation(
            binding,
            self.seq.checked_add(1).ok_or(SubagentRecordError)?,
        )?;
        Ok(scope)
    }

    fn check_child_query_owner(
        &self,
        binding: &ChildSourceQueryV1,
        now: u64,
    ) -> Result<CaseScope, SubagentRecordError> {
        let ledger = self.plans.get(&binding.plan).ok_or(SubagentRecordError)?;
        let task = ledger
            .plan
            .tasks
            .iter()
            .find(|task| task.task_id == binding.task_id)
            .ok_or(SubagentRecordError)?;
        let share = ledger
            .plan
            .query_resources
            .iter()
            .find(|share| share.task_id == task.task_id)
            .ok_or(SubagentRecordError)?;
        let scope = CaseScope::parse(&share.scope).map_err(|_| SubagentRecordError)?;
        let rules = ledger.plan.policy.rules()?;
        let kind = self
            .types
            .get(&task.type_snapshot_sha256)
            .ok_or(SubagentRecordError)?;
        if self.failed
            || ledger.allocation().is_none()
            || !ledger.is_open()
            || ledger.is_preview()
            || ledger.results.contains_key(&task.task_id)
            || now >= task.deadline_at
            || binding.case_id != self.case.as_str()
            || binding.source_set != task.source_set_sha256
            || binding.budget_checkpoint != ledger.plan.budget_checkpoint_sha256
            || share.sources.binary_search(&binding.source_id).is_err()
            || !kind.definition().permits_tool(&Tool::SourceQuery)
            || !scope.is_within(&self.scope)
            || rules
                .scope
                .as_ref()
                .is_some_and(|ceiling| !scope.is_within(ceiling))
            || !ledger
                .checkpoints
                .get(&task.task_id)
                .into_iter()
                .flatten()
                .any(|checkpoint| {
                    !checkpoint.terminal
                        && checkpoint
                            .identity()
                            .is_ok_and(|id| id == binding.checkpoint)
                })
        {
            return Err(SubagentRecordError);
        }
        Ok(scope)
    }

    fn check_child_query_plan(
        &self,
        binding: &ChildSourceQueryV1,
        plan: &SourceQueryPlanV1,
        now: u64,
    ) -> Result<(), SubagentRecordError> {
        let scope = self.check_child_query_owner(binding, now)?;
        if !binding.matches_query(plan) {
            return Err(SubagentRecordError);
        }
        plan.validate_scope(&self.case, &scope, &self.scope)
            .map_err(|_| SubagentRecordError)
    }

    pub(crate) fn child_query_binding(
        &self,
        plan: &str,
        now: u64,
    ) -> Result<&ChildSourceQueryV1, SubagentRecordError> {
        let query = self
            .child_queries
            .plans
            .get(&SubagentDigest::parse(plan)?)
            .ok_or(SubagentRecordError)?;
        self.check_child_query_plan(&query.binding, &query.plan, now)?;
        Ok(&query.binding)
    }

    pub(super) fn verify_child_capture(
        &self,
        capture: SubagentDigest,
        attribution: &super::TaskDispatchAttribution,
    ) -> Result<(), SubagentRecordError> {
        let retained = self
            .child_queries
            .captures
            .get(&capture)
            .filter(|value| value.settled)
            .ok_or(SubagentRecordError)?;
        let query = self
            .child_queries
            .plans
            .get(&retained.query)
            .ok_or(SubagentRecordError)?;
        if query.binding.task_id != attribution.task_id
            || query.binding.branch_proposal != attribution.proposal_sha256
            || query.binding.source_set != attribution.source_set_sha256
        {
            return Err(SubagentRecordError);
        }
        Ok(())
    }

    pub(super) fn has_child_query_bindings(&self) -> bool {
        !self.child_queries.plans.is_empty()
    }

    pub(super) fn verify_child_query_proposals(
        &self,
        chunk: &CheckedBranchChunk,
        checkpoint: &SubagentCheckpointV1,
    ) -> Result<(), SubagentRecordError> {
        let Some(id) = self.child_queries.checkpoints.get(&checkpoint.identity()?) else {
            return Ok(());
        };
        let query = self
            .child_queries
            .plans
            .get(id)
            .ok_or(SubagentRecordError)?;
        let proposal = chunk
            .entries()
            .iter()
            .find(|entry| entry.hash == query.binding.branch_proposal)
            .ok_or(SubagentRecordError)?;
        let SubagentBranchPayload::ToolProposal(body) = &proposal.body.payload else {
            return Err(SubagentRecordError);
        };
        if body.tool != Tool::SourceQuery.as_str()
            || SourceQueryV1::from_proposal(&body.arguments).map_err(|_| SubagentRecordError)?
                != *query.plan.query()
        {
            return Err(SubagentRecordError);
        }
        Ok(())
    }
}
