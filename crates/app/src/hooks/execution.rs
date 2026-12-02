use super::{HookAdmission, HookError, HookFailure, HookInvocation, HookRequest, HookResponse};
use crate::{
    AppError, AuditEventKind, AuditOrigin, AuthorizedCall, CancellationToken, CaseId, Engine, hex,
    sha256,
};
use std::collections::BTreeMap;

pub(crate) type ToolHookAdmissions = BTreeMap<[u8; 32], HookAdmission>;

pub(crate) struct ToolHooks {
    admissions: ToolHookAdmissions,
    action: String,
    notices: Vec<String>,
}

impl ToolHooks {
    pub(crate) fn is_empty(&self) -> bool {
        self.admissions.is_empty()
    }

    pub(crate) fn append_notices(&self, result: &mut String) {
        for notice in &self.notices {
            result.push_str("\n[Local hook] ");
            result.push_str(notice);
        }
    }

    fn notice(notices: &mut Vec<String>, phase: u8, report: (u8, Option<String>)) {
        const MAX_NOTICES: usize = 8;
        if notices.len() >= MAX_NOTICES {
            return;
        }
        let (outcome, text) = report;
        match (outcome, text) {
            (1, Some(text)) if !text.is_empty() => {
                notices.push(crate::ports::model::output::utf8_prefix(&text, 256).into());
            }
            (3..=6, _) => {
                let phase_name = if phase == 0 { "Before" } else { "After" };
                notices.push(format!(
                    "{phase_name} hook did not complete (outcome {outcome})"
                ));
            }
            _ => {}
        }
    }
}

impl Engine<'_> {
    pub(crate) async fn before_tool_hooks(
        &self,
        id: &CaseId,
        call: &AuthorizedCall,
        binding: Option<[u8; 32]>,
        cancel: &CancellationToken,
    ) -> Result<ToolHooks, AppError> {
        let tool = call.tool().as_str();
        let admissions = self.hooks_for_tool(tool).await?;
        self.before_bound_tool_hooks(
            id,
            tool,
            admissions,
            || match binding {
                Some(known) => Ok(hex(&known)),
                None => tool_action(id, call),
            },
            cancel,
        )
        .await
    }

    pub(crate) async fn before_case_tool_hooks(
        &self,
        id: &CaseId,
        tool: &'static str,
        binding: [u8; 32],
        admissions: Option<ToolHookAdmissions>,
        cancel: &CancellationToken,
    ) -> Result<ToolHooks, AppError> {
        let id = id.clone();
        let cancel = cancel.clone();
        self.blocking_local(move |local| {
            // Other delegated tasks may take a case lock synchronously. Finish
            // this bounded execution on a worker even if their executor waits.
            let _lock = local.repo.lock_case(&id)?;
            let admissions = match admissions {
                Some(snapshot) => snapshot,
                None => local.active_tool_hooks(tool)?,
            };
            crate::run_async(local.before_bound_tool_hooks(
                &id,
                tool,
                admissions,
                || Ok(hex(&binding)),
                &cancel,
            ))
        })
        .await
    }

    pub(crate) async fn before_bound_tool_hooks(
        &self,
        id: &CaseId,
        tool: &'static str,
        admissions: ToolHookAdmissions,
        action: impl FnOnce() -> Result<String, AppError> + Send,
        cancel: &CancellationToken,
    ) -> Result<ToolHooks, AppError> {
        if admissions.is_empty() {
            return Ok(ToolHooks {
                admissions,
                action: String::new(),
                notices: Vec::new(),
            });
        }

        let mut hooks = ToolHooks {
            admissions,
            action: action()?,
            notices: Vec::new(),
        };
        for (hash, admission) in &hooks.admissions {
            if admission.mode > 1 {
                continue;
            }
            let invocation = uuid::Uuid::new_v4().to_string();
            let request = HookRequest::before(&invocation, tool, &hooks.action);
            let decision = self
                .invoke_hook(
                    id,
                    *hash,
                    admission,
                    &request,
                    &invocation,
                    &hooks.action,
                    0,
                    cancel,
                )
                .await?;
            if admission.mode == 0 && !matches!(decision.0, 0 | 1) {
                return Err(HookError::Blocked.into());
            }
            ToolHooks::notice(&mut hooks.notices, 0, decision);
        }
        // A changed before-hook set cannot silently authorize this action.
        let current = self.hooks_for_tool(tool).await?;
        let before = |map: &BTreeMap<_, HookAdmission>| {
            map.iter()
                .filter(|(_, hook)| hook.mode <= 1)
                .map(|(hash, _)| *hash)
                .collect::<Vec<_>>()
        };
        if before(&hooks.admissions) != before(&current) {
            return Err(HookError::Blocked.into());
        }
        Ok(hooks)
    }

    pub(crate) async fn finish_tool_hooks(
        &self,
        id: &CaseId,
        call: &AuthorizedCall,
        mut hooks: ToolHooks,
        mut result: Result<(String, String), AppError>,
        cancel: &CancellationToken,
    ) -> Result<(String, String), AppError> {
        if let Err(error) = self
            .after_tool_hooks(id, call.tool().as_str(), &mut hooks, result.is_ok(), cancel)
            .await
        {
            tracing::warn!(%error, "local after-hook receipt could not be recorded");
        }
        if let Ok((text, _)) = &mut result {
            hooks.append_notices(text);
        }
        result
    }

    pub(crate) async fn after_tool_hooks(
        &self,
        id: &CaseId,
        tool: &'static str,
        hooks: &mut ToolHooks,
        completed: bool,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        for (hash, admission) in &hooks.admissions {
            if admission.mode != 2 {
                continue;
            }
            let invocation = uuid::Uuid::new_v4().to_string();
            let request = HookRequest::after(&invocation, tool, &hooks.action, completed);
            let report = self
                .invoke_hook(
                    id,
                    *hash,
                    admission,
                    &request,
                    &invocation,
                    &hooks.action,
                    1,
                    cancel,
                )
                .await?;
            ToolHooks::notice(&mut hooks.notices, 1, report);
        }
        Ok(())
    }

    pub(crate) async fn hooks_for_tool(
        &self,
        tool: &'static str,
    ) -> Result<ToolHookAdmissions, AppError> {
        self.blocking_local(move |local| local.active_tool_hooks(tool))
            .await
    }

    pub(crate) fn active_tool_hooks(&self, tool: &str) -> Result<ToolHookAdmissions, AppError> {
        let mut active = self.active_hooks()?;
        active.retain(|_, hook| hook.tools.iter().any(|name| name == tool));
        Ok(active)
    }

    #[allow(clippy::too_many_arguments)]
    async fn invoke_hook(
        &self,
        id: &CaseId,
        hash: [u8; 32],
        admission: &HookAdmission,
        request: &HookRequest<'_>,
        invocation: &str,
        action: &str,
        phase: u8,
        cancel: &CancellationToken,
    ) -> Result<(u8, Option<String>), AppError> {
        let Some(runtime) = &self.hook_runtime else {
            return Ok((4, None));
        };
        let request_bytes = request.canonical(admission)?;
        let case = self.repo.get_case(id)?;
        if case.sealed {
            return Err(AppError::Sealed);
        }
        // The authorized tool path already owns the case lock.
        if self.case_scope_exceeds_policy(&case)? {
            return Err(HookError::Blocked.into());
        }

        // The case lock also makes the prospective proof limit and receipt atomic
        // with respect to a different tool or status-hook invocation.
        let entries = self.audit_log.entries(id)?;
        match self.require_runtime_proof_capacity(
            &entries,
            crate::mcp::PendingRuntimeProof::Hook(hash),
            cancel,
        ) {
            Ok(()) => {}
            Err(AppError::Mcp(crate::mcp::McpError::Capacity)) => return Ok((4, None)),
            Err(AppError::Cancelled) => return Ok((6, None)),
            Err(error) => return Err(error),
        }
        let mut launch_attempted = false;
        let result = if admission.policy != self.hook_policy_digest()
            || !self.active_hooks()?.contains_key(&hash)
        {
            Err(HookFailure::Unavailable)
        } else if let Ok(_slot) = runtime.slots.try_acquire() {
            launch_attempted = true;
            runtime
                .launcher
                .run(admission, &request_bytes, cancel)
                .await
        } else {
            Err(HookFailure::Unavailable)
        };
        let (outcome, result, text) = match result {
            Ok(raw) => match HookResponse::guarded(&raw, request, admission, self.guard.as_ref()) {
                Ok(response) => (
                    response.decision(),
                    Some(hex(&sha256(
                        &response.canonical(admission.max_output_bytes as usize)?,
                    ))),
                    Some(response.text().to_owned()),
                ),
                Err(_) => (5, None, None),
            },
            Err(HookFailure::TimedOut) => (3, None, None),
            Err(HookFailure::Unavailable) => (4, None, None),
            Err(HookFailure::InvalidResponse) => (5, None, None),
            Err(HookFailure::Cancelled) => (6, None, None),
        };
        let receipt = HookInvocation {
            version: 1,
            case_id: id.as_str().into(),
            invocation: invocation.into(),
            admission: hex(&hash),
            phase,
            tool_action: action.into(),
            outcome,
            input: hex(&sha256(&request_bytes)),
            result,
        };
        self.record_hook_invocation(id, runtime, &receipt, launch_attempted)?;
        Ok((outcome, text))
    }

    fn record_hook_invocation(
        &self,
        id: &CaseId,
        runtime: &super::HookRuntime,
        receipt: &HookInvocation,
        launch_attempted: bool,
    ) -> Result<(), AppError> {
        let mut agent = self.local_handle();
        agent.signer = runtime.agent.clone();
        let recorded = receipt
            .payload()
            .map_err(AppError::from)
            .and_then(|payload| {
                agent.audit(
                    id,
                    AuditOrigin::Agent,
                    AuditEventKind::HookInvocationV1,
                    &payload,
                    None,
                )
            });
        if recorded.is_err() && receipt.phase == 1 && launch_attempted {
            runtime.record_receipt_warning(id);
        }
        recorded
    }

    pub(crate) async fn finish_source_query_hooks(
        &self,
        id: &CaseId,
        call: &AuthorizedCall,
        mut hooks: ToolHooks,
        result: &mut Result<crate::source_queries::AcquiredSourceQuery, AppError>,
        cancel: &CancellationToken,
    ) {
        if hooks.admissions.is_empty() {
            return;
        }
        let case = id.clone();
        let tool = call.tool().as_str();
        let completed = result.is_ok();
        let cancel = cancel.clone();
        let guarded = self
            .blocking_local(move |local| {
                let _lock = local.repo.lock_case(&case)?;
                if let Err(error) = crate::run_async(
                    local.after_tool_hooks(&case, tool, &mut hooks, completed, &cancel),
                ) {
                    tracing::warn!(%error, "local after-hook receipt could not be recorded");
                }
                Ok(hooks)
            })
            .await;
        match (guarded, result) {
            (Ok(hooks), Ok(acquired)) => hooks.append_notices(&mut acquired.hook_notices),
            (Err(error), _) => tracing::warn!(%error, "local after-hook case lock failed"),
            _ => {}
        }
    }

    pub(crate) fn require_source_query_before_hooks(
        &self,
        entries: &[crate::SignedEntry],
        plan: &crate::SignedEntry,
    ) -> Result<(), AppError> {
        // The acquisition path already holds the global-operations lock and
        // has authenticated this case's ledger.
        let active = self.active_hooks_unlocked()?;
        let action = hex(&plan.hash);
        for (hash, admission) in active {
            if admission.mode != 0 || !admission.tools.iter().any(|tool| tool == "source_query") {
                continue;
            }
            if admission.policy != self.hook_policy_digest() {
                return Err(HookError::Blocked.into());
            }
            let target = hex(&hash);
            let mut observed = None;
            for entry in entries
                .iter()
                .rev()
                .take_while(|entry| entry.seq > plan.seq)
            {
                if entry.kind == AuditEventKind::HookInvocationV1 {
                    let receipt = HookInvocation::from_payload(&entry.payload)?;
                    if receipt.admission == target
                        && receipt.tool_action == action
                        && receipt.phase == 0
                    {
                        observed = Some(receipt.outcome);
                        break;
                    }
                }
            }
            if !matches!(observed, Some(0 | 1)) {
                return Err(HookError::Blocked.into());
            }
        }
        Ok(())
    }

    pub fn refresh_hook_status(
        &self,
        id: &CaseId,
        cancel: &CancellationToken,
    ) -> Result<Option<String>, AppError> {
        let Some(runtime) = &self.hook_runtime else {
            return Ok(None);
        };
        let Some((hash, admission)) = self
            .active_hooks()?
            .into_iter()
            .find(|(_, hook)| hook.mode == 3)
        else {
            return Ok(None);
        };

        let _lock = self.repo.lock_case(id)?;
        if cancel.is_cancelled() || self.repo.get_case(id)?.sealed {
            return Ok(None);
        }
        self.verify_unlocked_cancelable(id, cancel)?;
        let entries = self.audit_log.entries(id)?;
        let mut count = 0;
        let mut last = None;
        for entry in &entries {
            if entry.kind == AuditEventKind::HookInvocationV1
                && HookInvocation::from_payload(&entry.payload)?.phase == 2
            {
                count += 1;
                last = Some(entry.at);
            }
        }
        let now = self.clock.now()?;
        if count >= runtime.status_limit || last.is_some_and(|at| now.saturating_sub(at) < 2) {
            let cache = runtime.status.lock().map_err(|_| HookError::Unavailable)?;
            return Ok(cache
                .as_ref()
                .filter(|(case, _)| case == id)
                .map(|(_, text)| text.clone()));
        }
        let budget = crate::budget_status(&entries, &self.policy)?;
        let invocation = uuid::Uuid::new_v4().to_string();
        let request = HookRequest::status(
            &invocation,
            budget.usage.tool_calls,
            budget.usage.model_tokens,
        );
        let (_, text) = crate::run_async(self.invoke_hook(
            id,
            hash,
            &admission,
            &request,
            &invocation,
            super::records::ZERO_HASH,
            2,
            cancel,
        ))?;
        let mut cache = runtime.status.lock().map_err(|_| HookError::Unavailable)?;
        *cache = text.as_ref().map(|text| (id.clone(), text.clone()));
        Ok(text)
    }
}

fn tool_action(id: &CaseId, call: &AuthorizedCall) -> Result<String, AppError> {
    let action = serde_json::json!({
        "case_id": id.as_str(),
        "tool": call.tool().as_str(),
        "arguments": call.proposal_args(),
        "decision_sequence": call.decision_seq(),
    });
    let mut preimage = b"irmind-hook-action-v1\0".to_vec();
    preimage
        .extend(crate::canonical_j::typed_body(&action, 256 << 10).map_err(|_| HookError::Record)?);
    Ok(hex(&sha256(&preimage)))
}
