use super::{
    CompiledSourceQueryV1, QueryTime, SourceQueryError, SourceQueryPlanV1, SourceQueryV1,
    admission::{ActiveSourceAdoption, active_source_adoption, adopted_threshold},
    ports::QuerySourceBinding,
};
use crate::subagents::{ChildQueryContext, SubagentRecord as _};
use crate::{
    AppError, AuditEventKind, AuthorizedCall, CancellationToken, CaseId, CaseScope, Engine,
    ParserIdentity, Tool,
};
use std::time::Duration;

pub struct PreparedSourceQuery {
    pub plan_id: String,
    pub canonical_plan: String,
    pub needs_analyst_approval: bool,
}

pub(super) struct PlanInput<'a> {
    pub case: &'a CaseId,
    pub query: SourceQueryV1,
    pub compiled: CompiledSourceQueryV1,
    pub binding: &'a QuerySourceBinding,
    pub adoption: &'a ActiveSourceAdoption<'a>,
    pub decoder: ParserIdentity<'a>,
    pub scope_proof: String,
    pub task_id: Option<String>,
    pub revision: u64,
    pub attempt: u64,
    pub at: QueryTime,
}

impl Engine<'_> {
    /// Prepare an exact query plan in an attended case after validating the
    /// current signed adoption and case scope. Preflight cannot obtain a lease.
    pub async fn plan_source_query(
        &self,
        call: &AuthorizedCall,
        cancel: &CancellationToken,
    ) -> Result<PreparedSourceQuery, AppError> {
        self.prepare_source_query(call, None, cancel).await
    }

    pub(crate) async fn prepare_source_query(
        &self,
        call: &AuthorizedCall,
        child: Option<&ChildQueryContext<'_>>,
        cancel: &CancellationToken,
    ) -> Result<PreparedSourceQuery, AppError> {
        self.require_attended_analyst("plan source query")?;
        if call.tool() != &Tool::SourceQuery {
            return Err(SourceQueryError::Scope.into());
        }
        let case = call.case_id();
        let query = SourceQueryV1::from_proposal(call.proposal_args())?;
        let ports = self
            .source_queries
            .as_ref()
            .ok_or(SourceQueryError::Unavailable)?;
        let binding = ports.binding(query.source())?;
        let decoder = ports.page_decoder(&binding.source)?.identity();
        let executor = ports.executor_for(&binding.source)?;
        let compiled = compile_adopted_query(executor.as_ref(), &binding.source, &query)?;
        let operations = self.audit_log.global_operations()?;
        self.verify_global_operation_entries(&operations)?;
        let adoption = active_source_adoption(&binding.source, &operations)?;
        adoption.check_limits(binding)?;
        let (scope, revision) = {
            let _case_lock = self.repo.lock_case(case)?;
            self.query_preflight_state(call, binding, &query, &operations, child, cancel)?
        };
        let preflight = self
            .bounded_query_preflight(
                executor.as_ref(),
                call,
                &compiled,
                binding.limits.deadline_seconds,
                child,
                cancel,
            )
            .await?;
        let _case_lock = self.repo.lock_case(case)?;
        let _global_lock = self.audit_log.lock_global_operations()?;
        let current = self.audit_log.global_operations()?;
        self.verify_global_operation_entries(&current)?;
        if active_source_adoption(&binding.source, &current)?
            .operation
            .hash
            != adoption.operation.hash
            || self.query_preflight_state(call, binding, &query, &current, child, cancel)?
                != (scope.clone(), revision)
        {
            return Err(SourceQueryError::Approval.into());
        }
        let last = self
            .audit_log
            .last_entry(case)?
            .ok_or(AppError::InvalidChain(0))?;
        let plan = SourceQueryPlanV1::prepare(
            PlanInput {
                case,
                query,
                compiled,
                binding,
                adoption: &adoption,
                decoder,
                scope_proof: scope,
                task_id: child.map(ChildQueryContext::task),
                revision,
                attempt: last.seq.checked_add(1).ok_or(SourceQueryError::Limit)?,
                at: self.query_now()?,
            },
            preflight,
        )?;
        let threshold = adopted_threshold(&plan, adoption.operation, self.verifier.as_ref())?;
        let entry =
            self.sign_query_frame(case, Some(&last), AuditEventKind::SourceQueryPlanV1, &plan)?;
        if let Some(context) = child {
            self.publish_child_query_plan(case, context, &plan, &entry, &current, cancel)?;
        } else {
            self.audit_log.append(&entry)?;
        }
        Ok(PreparedSourceQuery {
            plan_id: plan.content_id()?,
            canonical_plan: entry.payload,
            // Query-specific consent is layered on the normal engine policy.
            needs_analyst_approval: plan.requires_approval(threshold, false),
        })
    }

    async fn bounded_query_preflight(
        &self,
        executor: &dyn super::SourceQueryExecutor,
        call: &AuthorizedCall,
        compiled: &CompiledSourceQueryV1,
        mut seconds: u64,
        child: Option<&ChildQueryContext<'_>>,
        cancel: &CancellationToken,
    ) -> Result<super::QueryPreflightV1, AppError> {
        if let Some(context) = child {
            seconds = seconds.min(context.deadline().saturating_sub(self.clock.now()?));
        }
        if seconds == 0 {
            return Err(SourceQueryError::Approval.into());
        }
        tokio::select! {
            biased;
            () = cancel.cancelled() => Err(AppError::Cancelled),
            result = tokio::time::timeout(Duration::from_secs(seconds), executor.preflight(call, compiled, cancel)) =>
                result.map_err(|_| SourceQueryError::Unresolved)?,
        }
    }

    fn publish_child_query_plan(
        &self,
        case: &CaseId,
        context: &ChildQueryContext<'_>,
        plan: &SourceQueryPlanV1,
        entry: &crate::SignedEntry,
        operations: &[crate::SignedOperation],
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        let binding = context
            .binding(plan.source().id(), &plan.content_id()?)
            .map_err(|_| SourceQueryError::Subagent)?;
        let mut agent = self.local_handle();
        agent.signer = self
            .skills
            .as_ref()
            .ok_or(SourceQueryError::Unavailable)?
            .agent
            .clone();
        let binding_frame = agent.signed_entry_after(
            case,
            Some(entry),
            crate::AuditOrigin::Agent,
            AuditEventKind::ChildSourceQueryV1,
            &binding
                .audit_payload()
                .map_err(|_| SourceQueryError::Invalid)?,
            None,
        )?;
        let mut history = self.audit_log.entries(case)?;
        let start = history.len();
        let mut branches = self.child_query_journal(case, cancel)?;
        branches.accept(entry, self.verifier.as_ref())?;
        branches.accept(&binding_frame, self.verifier.as_ref())?;
        history.extend([entry.clone(), binding_frame]);
        super::SourceQueryJournal::replay(&history, operations, self.verifier.as_ref(), cancel)?;
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        self.audit_log.append_batch(&history[start..])
    }

    pub(crate) fn child_query_share(
        &self,
        proposal: &crate::subagents::SubagentTaskProposal,
        cancel: &CancellationToken,
    ) -> Result<Option<crate::subagents::ChildQueryShare>, AppError> {
        let Some(budget) = proposal.query_budget else {
            return Ok(None);
        };
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        let scope = proposal
            .remote_scope
            .as_ref()
            .ok_or(SourceQueryError::Scope)?;
        let CaseScope::Remote {
            sources,
            accounts,
            projects,
            ..
        } = scope
        else {
            return Err(SourceQueryError::Scope.into());
        };
        if proposal.type_id != "cloud" || sources.is_empty() || sources.len() > 32 {
            return Err(SourceQueryError::Subagent.into());
        }
        let ports = self
            .source_queries
            .as_ref()
            .ok_or(SourceQueryError::Unavailable)?;
        let _global = self.audit_log.lock_global_operations()?;
        let operations = self.audit_log.global_operations()?;
        self.verify_global_operation_entries(&operations)?;
        for source in sources {
            let binding = ports.binding(source)?;
            let owners = if binding.source.module() == "query-bigquery" {
                projects
            } else {
                accounts
            };
            if !owners.contains(binding.source.owner()) {
                return Err(SourceQueryError::Scope.into());
            }
            active_source_adoption(&binding.source, &operations)?.check_limits(binding)?;
        }
        Ok(Some(crate::subagents::ChildQueryShare {
            task_id: crate::subagents::SubagentDigest::from_bytes([0; 32]),
            sources: sources.iter().cloned().collect(),
            scope: scope
                .to_current_string()
                .map_err(|_| SourceQueryError::Scope)?,
            scan_bytes: budget.scan_bytes,
            retained_rows: budget.retained_rows,
            retained_bytes: budget.retained_bytes,
        }))
    }

    pub(crate) fn preview_child_query_budget(
        &self,
        case: &CaseId,
        plan: &crate::subagents::SubagentPlanV2,
        cancel: &CancellationToken,
    ) -> Result<bool, AppError> {
        if plan.query_resources.is_empty() {
            return Ok(false);
        }
        let entries = self.audit_log.entries(case)?;
        self.check_live_query_allocation(&entries)?;
        let operations = self.audit_log.global_operations()?;
        self.verify_global_operation_entries(&operations)?;
        let journal = super::SourceQueryJournal::replay(
            &entries,
            &operations,
            self.verifier.as_ref(),
            cancel,
        )?;
        Ok(plan
            .requires_query_consent(journal.broker.remaining()?)
            .map_err(|_| SourceQueryError::Budget)?)
    }

    fn query_preflight_state(
        &self,
        call: &AuthorizedCall,
        binding: &QuerySourceBinding,
        query: &SourceQueryV1,
        operations: &[crate::SignedOperation],
        child: Option<&ChildQueryContext<'_>>,
        cancel: &CancellationToken,
    ) -> Result<(String, u64), AppError> {
        let mut scope = self.live_query_scope(call, binding, query, child.is_some(), cancel)?;
        if let Some(context) = child {
            let (narrowed, checkpoint) = context.verify(self, call, cancel)?;
            if !binding.source.admits(query, &narrowed) {
                return Err(SourceQueryError::Scope.into());
            }
            scope = checkpoint;
        }
        let entries = self.audit_log.entries(call.case_id())?;
        self.check_live_query_allocation(&entries)?;
        let journal = super::SourceQueryJournal::replay(
            &entries,
            operations,
            self.verifier.as_ref(),
            cancel,
        )?;
        let revision = journal.broker.preflight_revision(
            &binding.source,
            &binding.limits,
            child.map(ChildQueryContext::task).as_deref(),
        )?;
        Ok((scope, revision))
    }

    fn live_query_scope(
        &self,
        call: &AuthorizedCall,
        binding: &QuerySourceBinding,
        query: &SourceQueryV1,
        child: bool,
        cancel: &CancellationToken,
    ) -> Result<String, AppError> {
        let id = call.case_id();
        self.verify_unlocked_cancelable(id, cancel)?;
        let case = self.repo.get_case(id)?;
        if case.sealed {
            return Err(AppError::Sealed);
        }
        let policy = self.policy_for_case_unlocked(id)?;
        policy
            .permits(
                &Tool::SourceQuery,
                self.completed_calls_unlocked(id)?
                    .saturating_sub(usize::from(child)),
            )
            .map_err(|reason| AppError::Policy(reason.into()))?;
        let proposal = crate::ProposedCall {
            tool: Tool::SourceQuery,
            args: call.proposal_args().clone(),
        };
        let proposed = crate::Tainted::from_external(
            proposal,
            crate::Provenance::new([0; 32], None, crate::SourceKind::ModelProposal),
        );
        match irmind_domain::evaluate_tainted_with_rules(
            &case,
            proposed,
            call.decision_seq(),
            self.mode,
            self.turn_has_detections(id)?,
            self.clock.now()?,
            &policy,
        ) {
            crate::Decision::Allow(_) => {}
            crate::Decision::Deny(reason) => return Err(AppError::Policy(reason.into())),
            crate::Decision::NeedsApproval(_) => return Err(SourceQueryError::Approval.into()),
        }
        let scope = CaseScope::parse(&case.scope).map_err(|_| SourceQueryError::Scope)?;
        let ceiling = self.policy.scope.as_ref().ok_or(SourceQueryError::Scope)?;
        if !scope.is_within(ceiling)
            || !binding.source.admits(query, &scope)
            || !binding.source.admits(query, ceiling)
        {
            return Err(SourceQueryError::Scope.into());
        }
        let entries = self.audit_log.entries(id)?;
        let proof = entries
            .iter()
            .rev()
            .find(|entry| {
                matches!(
                    entry.kind,
                    AuditEventKind::CaseCreated | AuditEventKind::CaseScopeChanged
                )
            })
            .ok_or(AppError::InvalidChain(0))?;
        Ok(crate::hex(&proof.hash))
    }

    pub(super) fn query_now(&self) -> Result<QueryTime, AppError> {
        QueryTime::from_clock(self.clock.as_ref())
    }
}

fn compile_adopted_query(
    executor: &dyn super::SourceQueryExecutor,
    source: &super::ResolvedQuerySourceV1,
    query: &SourceQueryV1,
) -> Result<CompiledSourceQueryV1, AppError> {
    if executor.descriptor().version != source.module_version() {
        return Err(SourceQueryError::Unavailable.into());
    }
    executor.compile(source, query)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::source_queries::{QueryPreflightV1, SourceQueryLimits, canonical_query_json};
    use irmind_domain::{EvidenceHash, MappingIdentityV1};

    #[test]
    fn the_preflight_commitment_is_bound_to_the_compiler_and_signed_adoption() {
        let wire: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../../../../docs/development/source-query-format-vectors/plan.json"
        ))
        .unwrap();
        let operation = serde_json::from_slice(include_bytes!(
            "../../../../docs/development/source-query-format-vectors/signed-configuration.json"
        ))
        .unwrap();
        let binding = QuerySourceBinding {
            source: serde_json::from_value(wire["source"].clone()).unwrap(),
            limits: serde_json::from_value::<SourceQueryLimits>(wire["limits"].clone()).unwrap(),
            mapping: MappingIdentityV1::try_new(
                "synthetic-query-map",
                "1",
                irmind_domain::COMMON_EVENT_V1,
                EvidenceHash::from_bytes([8; 32]),
            )
            .unwrap(),
        };
        let adoption =
            active_source_adoption(&binding.source, std::slice::from_ref(&operation)).unwrap();
        let case = CaseId::parse(wire["case_id"].as_str().unwrap()).unwrap();
        let input = || PlanInput {
            case: &case,
            query: serde_json::from_value(wire["query"].clone()).unwrap(),
            compiled: serde_json::from_value(wire["compiled"].clone()).unwrap(),
            binding: &binding,
            adoption: &adoption,
            decoder: ParserIdentity {
                name: "query-athena-cloudtrail",
                version: "1",
            },
            revision: 1,
            attempt: 1,
            scope_proof: "a".repeat(64),
            task_id: None,
            at: QueryTime::parse(wire["at"].as_str().unwrap()).unwrap(),
        };
        let mut preflight: QueryPreflightV1 =
            serde_json::from_value(wire["preflight"].clone()).unwrap();
        assert!(SourceQueryPlanV1::prepare(input(), preflight.clone()).is_err());
        preflight.plan_digest = crate::hex(&crate::sha256(
            &canonical_query_json(&input().compiled).unwrap(),
        ));
        let plan = SourceQueryPlanV1::prepare(input(), preflight).unwrap();
        let canonical = canonical_query_json(&plan).unwrap();
        assert_eq!(
            SourceQueryPlanV1::decode(&canonical)
                .unwrap()
                .content_id()
                .unwrap(),
            plan.content_id().unwrap()
        );
        assert_eq!(plan.adoption(), crate::hex(&operation.hash));
    }
}
