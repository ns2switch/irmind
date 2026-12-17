use super::{AnalystVerifierAdapter, ApprovalEvent, ApprovalRequest, PendingEvent};
use crate::{
    Actor, AnalystApprovalVerifier, AppError, AuthorizedCall, BTreeMap, CancellationToken, Case,
    CaseId, Decision, Engine, ExecutionMode, PendingApproval, ProposedCall, SignedEntry, hex,
    sha256,
};

type SignedResolution = (
    irmind_domain::AuditEventKind,
    Vec<u8>,
    Option<String>,
    Option<AuthorizedCall>,
);

/// Current requests and the scope needed to verify their historical challenge.
#[derive(Default)]
pub(crate) struct ApprovalReplay {
    open: BTreeMap<String, ApprovalRequest>,
    scope: super::scope::ScopeReplay,
}

impl ApprovalReplay {
    pub(crate) fn accept(
        &mut self,
        case: &Case,
        verifier: &dyn crate::Verifier,
        entry: &SignedEntry,
    ) -> Result<(), AppError> {
        self.scope.accept(entry)?;
        if entry.kind == irmind_domain::AuditEventKind::NeedsApproval {
            let request = Engine::parse_pending_event(&self.scope.case(case, entry.seq)?, entry)?;
            if self.open.insert(request.id.clone(), request).is_some() {
                return Err(AppError::InvalidChain(entry.seq));
            }
        } else if entry.kind == irmind_domain::AuditEventKind::ApprovalGranted
            || entry.kind == irmind_domain::AuditEventKind::ApprovalDenied
        {
            let event: ApprovalEvent = serde_json::from_str(&entry.payload)
                .map_err(|_| AppError::InvalidChain(entry.seq))?;
            let request = self
                .open
                .remove(&event.id)
                .ok_or(AppError::InvalidChain(entry.seq))?;
            if event.version != 1
                || event.executed
                || entry.actor != Actor::Analyst
                || (entry.kind == irmind_domain::AuditEventKind::ApprovalGranted
                    && event.reason.is_some())
                || (entry.kind == irmind_domain::AuditEventKind::ApprovalDenied
                    && event
                        .reason
                        .as_ref()
                        .is_none_or(|reason| reason.trim().is_empty() || reason.len() > 500))
            {
                return Err(AppError::InvalidChain(entry.seq));
            }
            let mut message = request.challenge;
            if entry.kind == irmind_domain::AuditEventKind::ApprovalDenied {
                message.extend_from_slice(b"\0deny");
            }
            let signature =
                hex::decode(&event.signature).map_err(|_| AppError::InvalidChain(entry.seq))?;
            if !AnalystVerifierAdapter(verifier).verify_analyst(&message, &signature) {
                return Err(AppError::InvalidChain(entry.seq));
            }
        }
        Ok(())
    }

    pub(crate) fn finish(self) -> Vec<ApprovalRequest> {
        self.open.into_values().collect()
    }
}

impl Engine<'_> {
    pub(crate) fn historical_pending_request_unlocked(
        &self,
        id: &CaseId,
        entry: &SignedEntry,
    ) -> Result<ApprovalRequest, AppError> {
        let case = self.repo.get_case(id)?;
        let entries = self.audit_log.entries(id)?;
        Self::parse_pending_event(&super::scope::case_at(&case, &entries, entry.seq)?, entry)
    }
    pub fn edit_approval(
        &self,
        id: &CaseId,
        request_id: &str,
        new_args: BTreeMap<String, String>,
    ) -> Result<String, AppError> {
        self.require_attended_analyst("edit approval")?;
        let _case_lock = self.repo.lock_case(id)?;
        let case = self.repo.get_case(id)?;
        if case.sealed {
            return Err(AppError::Sealed);
        }
        self.verify_unlocked(id)?;
        let request = self
            .pending_requests_unlocked(&case, &self.audit_log.entries(id)?)?
            .into_iter()
            .find(|request| request.id == request_id)
            .ok_or(AppError::Fixed(
                crate::FixedAppError::PolicyPendingApprovalNotFound,
            ))?;
        if let Some(task) = self.task_pending_binding_unlocked(id, &request)? {
            return self.edit_live_task_approval_unlocked(id, &case, &request, task, new_args);
        }
        self.require_root_approval_unlocked(id, &request)?;
        let proposal = ProposedCall {
            tool: request.tool.clone(),
            args: new_args,
        };
        self.policy_for_case_unlocked(id)?
            .permits(&proposal.tool, self.completed_calls_unlocked(id)?)
            .map_err(|reason| AppError::Policy(reason.into()))?;
        let last = self
            .audit_log
            .last_entry(id)?
            .ok_or(AppError::InvalidChain(0))?;
        let decision_seq = last.seq.checked_add(3).ok_or(AppError::Fixed(
            crate::FixedAppError::StorageAuditSequenceOverflow,
        ))?;
        let Decision::NeedsApproval(replacement) = irmind_domain::evaluate_with_rules(
            &case,
            proposal.clone(),
            decision_seq,
            request.mode,
            self.clock.now()?,
            &self.policy,
        ) else {
            return Err(AppError::Fixed(
                crate::FixedAppError::PolicyEditedArgumentsDoNotProduceAPendingApproval,
            ));
        };
        let replacement_id = hex(&sha256(&replacement.challenge()));
        self.supersede_approval(id, &request, &proposal, &replacement_id)?;
        let stored_id = self.audit_pending(id, &replacement, request.mode)?;
        if stored_id != replacement_id {
            return Err(AppError::Fixed(
                crate::FixedAppError::PolicyEditedRequestIdMismatch,
            ));
        }
        Ok(format!(
            "edited request pending: {replacement_id}; no tool was executed"
        ))
    }

    fn supersede_approval(
        &self,
        id: &CaseId,
        request: &ApprovalRequest,
        proposal: &ProposedCall,
        replacement_id: &str,
    ) -> Result<(), AppError> {
        let case = self.repo.get_case(id)?;
        let old = PendingApproval::recover_with_rules(
            &case,
            request.mode,
            &request.challenge,
            self.clock.now()?,
            &self.policy,
        )
        .map_err(|_| {
            AppError::Fixed(crate::FixedAppError::PolicyStoredApprovalChallengeIsInvalid)
        })?;
        let signature = self.signer.sign(&old.rejection_challenge())?;
        old.reject(&signature, &AnalystVerifierAdapter(self.verifier.as_ref()))
            .map_err(|_| {
                AppError::Fixed(crate::FixedAppError::SignatureAnalystDenialSignatureIsInvalid)
            })?;
        let denied = ApprovalEvent {
            version: 1,
            id: request.id.clone(),
            signature: hex(&signature),
            reason: Some(format!("superseded by edited request {replacement_id}")),
            executed: false,
        };
        self.audit(
            id,
            crate::AuditOrigin::Analyst,
            irmind_domain::AuditEventKind::ApprovalDenied,
            &serde_json::to_string(&denied).map_err(|e| AppError::Storage(e.to_string()))?,
            None,
        )?;
        self.audit(
            id,
            crate::AuditOrigin::Analyst,
            irmind_domain::AuditEventKind::Proposal,
            &format!("{} {:?}", proposal.tool.as_str(), proposal.args),
            None,
        )?;
        Ok(())
    }

    pub(crate) fn resolve_approval_unlocked(
        &self,
        id: &CaseId,
        request_id: &str,
        denial: Option<&str>,
    ) -> Result<Option<AuthorizedCall>, AppError> {
        let case = self.repo.get_case(id)?;
        if case.sealed {
            return Err(AppError::Sealed);
        }
        self.verify_unlocked(id)?;
        let request = self
            .pending_requests_unlocked(&case, &self.audit_log.entries(id)?)?
            .into_iter()
            .find(|request| request.id == request_id)
            .ok_or(AppError::Fixed(
                crate::FixedAppError::PolicyPendingApprovalNotFound,
            ))?;
        self.require_root_approval_unlocked(id, &request)?;
        self.record_request_resolution_unlocked(id, &case, &request, denial)
    }

    pub(super) fn record_request_resolution_unlocked(
        &self,
        id: &CaseId,
        case: &Case,
        request: &ApprovalRequest,
        denial: Option<&str>,
    ) -> Result<Option<AuthorizedCall>, AppError> {
        self.record_gated_resolution_unlocked(id, case, request, denial, &|| Ok(()))
    }

    pub(super) fn record_gated_resolution_unlocked(
        &self,
        id: &CaseId,
        case: &Case,
        request: &ApprovalRequest,
        denial: Option<&str>,
        check: &dyn Fn() -> Result<(), AppError>,
    ) -> Result<Option<AuthorizedCall>, AppError> {
        check()?;
        let activation = if denial.is_none() {
            self.policy_for_case_unlocked(id)?
                .permits(&request.tool, self.completed_calls_unlocked(id)?)
                .map_err(|reason| AppError::Policy(reason.into()))?;
            Some(self.signed_entry(
                id,
                crate::AuditOrigin::System,
                irmind_domain::AuditEventKind::PolicyActivated,
                &self.policy_fingerprint,
                None,
            )?)
        } else {
            None
        };
        let resolution =
            self.prepare_resolution(id, case, request, denial, check, activation.as_ref());
        match resolution {
            Ok((approval, authorized)) => {
                if let Some(activation) = activation {
                    self.audit_log.append_batch(&[activation, approval])?;
                } else {
                    self.audit_log.append(&approval)?;
                }
                Ok(authorized)
            }
            Err(error) => {
                if let Some(activation) = activation {
                    self.audit_log.append(&activation)?;
                }
                Err(error)
            }
        }
    }

    fn prepare_resolution(
        &self,
        id: &CaseId,
        case: &Case,
        request: &ApprovalRequest,
        denial: Option<&str>,
        check: &dyn Fn() -> Result<(), AppError>,
        activation: Option<&SignedEntry>,
    ) -> Result<(SignedEntry, Option<AuthorizedCall>), AppError> {
        let recovery_case = if denial.is_some() {
            super::scope::case_at(case, &self.audit_log.entries(id)?, request.decision_seq)?
        } else {
            case.clone()
        };
        let pending = if denial.is_some() {
            PendingApproval::recover(
                &recovery_case,
                request.mode,
                &request.challenge,
                self.clock.now()?,
            )
        } else {
            PendingApproval::recover_with_rules(
                &recovery_case,
                request.mode,
                &request.challenge,
                self.clock.now()?,
                &self.policy,
            )
        }
        .map_err(|_| {
            AppError::Fixed(crate::FixedAppError::PolicyStoredApprovalChallengeIsInvalid)
        })?;
        check()?;
        let (kind, signature, reason, authorized) =
            self.sign_pending_resolution(pending, denial)?;
        check()?;
        let event = ApprovalEvent {
            version: 1,
            id: request.id.clone(),
            signature: hex(&signature),
            reason,
            executed: false,
        };
        let payload =
            serde_json::to_string(&event).map_err(|e| AppError::Storage(e.to_string()))?;
        let origin = crate::AuditOrigin::Analyst;
        let entry = if let Some(activation) = activation {
            self.signed_entry_after(id, Some(activation), origin, kind, &payload, None)?
        } else {
            self.signed_entry(id, origin, kind, &payload, None)?
        };
        Ok((entry, authorized))
    }

    fn sign_pending_resolution(
        &self,
        pending: PendingApproval,
        denial: Option<&str>,
    ) -> Result<SignedResolution, AppError> {
        let verifier = AnalystVerifierAdapter(self.verifier.as_ref());
        let result = if let Some(reason) = denial {
            let signature = self.signer.sign(&pending.rejection_challenge())?;
            pending.reject(&signature, &verifier).map_err(|_| {
                AppError::Fixed(crate::FixedAppError::SignatureAnalystDenialSignatureIsInvalid)
            })?;
            (
                irmind_domain::AuditEventKind::ApprovalDenied,
                signature,
                Some(reason.to_owned()),
                None,
            )
        } else {
            let signature = self.signer.sign(&pending.challenge())?;
            let authorized = pending
                .resolve(&signature, &verifier, self.clock.now()?)
                .map_err(|_| {
                    AppError::Fixed(
                        crate::FixedAppError::SignatureAnalystApprovalSignatureIsInvalid,
                    )
                })?;
            (
                irmind_domain::AuditEventKind::ApprovalGranted,
                signature,
                None,
                Some(authorized),
            )
        };
        Ok(result)
    }

    fn deny_task_approval(
        &self,
        id: &CaseId,
        request_id: &str,
        reason: &str,
    ) -> Result<bool, AppError> {
        self.require_attended_analyst("deny subagent approval")?;
        if reason.trim().is_empty() || reason.len() > 500 {
            return Err(AppError::Fixed(
                crate::FixedAppError::PolicyDenialReasonMustBe1500Bytes,
            ));
        }
        let _lock = self.repo.lock_case(id)?;
        let case = self.repo.get_case(id)?;
        if case.sealed {
            return Err(AppError::Sealed);
        }
        self.verify_unlocked(id)?;
        let request = self
            .pending_requests_unlocked(&case, &self.audit_log.entries(id)?)?
            .into_iter()
            .find(|request| request.id == request_id)
            .ok_or(AppError::Fixed(
                crate::FixedAppError::PolicyPendingApprovalNotFound,
            ))?;
        let Some(task) = self.task_pending_binding_unlocked(id, &request)? else {
            return Ok(false);
        };
        if self
            .record_request_resolution_unlocked(id, &case, &request, Some(reason))?
            .is_some()
        {
            return Err(AppError::InvalidChain(request.decision_seq));
        }
        self.deliver_task_approval(
            id,
            request_id,
            task,
            crate::subagents::runtime::approvals::TaskApprovalDecision::Denied,
        )?;
        Ok(true)
    }

    pub(crate) async fn resolve_approval(
        &self,
        id: &CaseId,
        request_id: &str,
        denial: Option<&str>,
        cancel: &CancellationToken,
    ) -> Result<String, AppError> {
        self.require_attended_analyst("resolve approval")?;
        if let Some(reason) = denial {
            let case = id.clone();
            let request = request_id.to_owned();
            let reason = reason.to_owned();
            if self
                .blocking_local(move |local| local.deny_task_approval(&case, &request, &reason))
                .await?
            {
                return Ok("Subagent request denied and recorded; no tool was executed".into());
            }
        } else {
            let case = id.clone();
            let request = request_id.to_owned();
            if let Some(message) = self
                .blocking_local(move |local| local.grant_live_task_approval(&case, &request))
                .await?
            {
                return Ok(message);
            }
        }
        let id_owned = id.clone();
        let _case_lock = self
            .blocking_local(move |local| local.repo.lock_case(&id_owned))
            .await?;
        let id_owned = id.clone();
        let request_id = request_id.to_owned();
        let denial = denial.map(str::to_owned);
        let authorized = self
            .blocking_local(move |local| {
                local.resolve_approval_unlocked(&id_owned, &request_id, denial.as_deref())
            })
            .await?;
        if let Some(call) = authorized {
            if let Some(reason) = self.unavailable_reason(&call) {
                self.audit_local(
                    id,
                    crate::AuditOrigin::Policy,
                    irmind_domain::AuditEventKind::Denied,
                    reason,
                    None,
                )
                .await?;
                return Ok(format!("approval recorded; {reason}; no request was sent"));
            }
            let (_, hash) = self.execute_authorized(id, &call, true, cancel).await?;
            Ok(format!("approval executed; evidence {hash}"))
        } else {
            Ok("request denied and recorded".into())
        }
    }

    pub(crate) fn pending_requests_unlocked(
        &self,
        case: &Case,
        entries: &[SignedEntry],
    ) -> Result<Vec<ApprovalRequest>, AppError> {
        let mut replay = ApprovalReplay::default();
        for entry in entries {
            replay.accept(case, self.verifier.as_ref(), entry)?;
        }
        Ok(replay.finish())
    }

    pub(crate) fn parse_pending_event(
        case: &Case,
        entry: &SignedEntry,
    ) -> Result<ApprovalRequest, AppError> {
        let (id, mode, challenge, structured) = if entry.payload.starts_with('{') {
            let event: PendingEvent = serde_json::from_str(&entry.payload)
                .map_err(|_| AppError::InvalidChain(entry.seq))?;
            if event.version != 1 {
                return Err(AppError::InvalidChain(entry.seq));
            }
            let mode = match event.mode.as_str() {
                "attended" => ExecutionMode::Attended,
                "unattended" => ExecutionMode::Unattended,
                _ => return Err(AppError::InvalidChain(entry.seq)),
            };
            let challenge =
                hex::decode(&event.challenge).map_err(|_| AppError::InvalidChain(entry.seq))?;
            (
                event.id,
                mode,
                challenge,
                Some((event.decision_seq, event.tool, event.args)),
            )
        } else {
            let (id, challenge) = entry
                .payload
                .strip_prefix("id=")
                .and_then(|value| value.split_once(";challenge="))
                .ok_or(AppError::InvalidChain(entry.seq))?;
            (
                id.to_owned(),
                ExecutionMode::Attended,
                hex::decode(challenge).map_err(|_| AppError::InvalidChain(entry.seq))?,
                None,
            )
        };
        // Historical signed requests remain readable when a later organization
        // policy narrows its ceiling. Resolution rechecks the current policy.
        let pending = PendingApproval::recover(case, mode, &challenge, entry.at)
            .map_err(|_| AppError::InvalidChain(entry.seq))?;
        if pending.decision_seq() != entry.seq
            || id != hex(&sha256(&challenge))
            || structured.as_ref().is_some_and(|(seq, tool, args)| {
                *seq != entry.seq
                    || tool != pending.proposal().tool.as_str()
                    || args != &pending.proposal().args
            })
        {
            return Err(AppError::InvalidChain(entry.seq));
        }
        Ok(ApprovalRequest {
            id,
            tool: pending.proposal().tool.clone(),
            args: pending.proposal().args.clone(),
            mode,
            decision_seq: entry.seq,
            challenge,
        })
    }
}
