use super::{PreparedSkillRead, ResolvedSkill, SkillTurn};
use crate::{
    Actor, AppError, AuditEventKind, AuditOrigin, CaseId, Engine, ExecutionMode, SkillLoadResult,
    SkillLoadV1, SkillReadReceipt, SkillReceiptVerifier,
};
use irmind_domain::{SkillName, SkillResourcePath};
impl Engine<'_> {
    pub(crate) fn read_skill_local(
        &self,
        id: &CaseId,
        name: &SkillName,
        resource: &str,
        turn: &mut SkillTurn,
        invocation: (uuid::Uuid, &str),
        cancel: &crate::CancellationToken,
    ) -> Result<String, AppError> {
        let prepared = self.prepare_skill_read(id, name, resource, turn, invocation, cancel)?;
        self.audit_skill_load(id, &prepared.receipt)?;
        if let Some(active) = prepared.active {
            turn.active = Some(active);
        }
        Ok(prepared.output)
    }
    pub(crate) fn prepare_skill_read(
        &self,
        id: &CaseId,
        name: &SkillName,
        resource: &str,
        turn: &mut SkillTurn,
        invocation: (uuid::Uuid, &str),
        cancel: &crate::CancellationToken,
    ) -> Result<PreparedSkillRead, AppError> {
        if !self.forensic_methods_enabled {
            return Err(AppError::Policy(super::METHODS_DISABLED.into()));
        }
        let (nonce, call) = invocation;
        let resolved = self.resolve_skill_cancelable(name, cancel)?;
        SkillResourcePath::parse(resource)?;
        let package = resolved.skill.package();
        let original = package
            .resources()
            .values()
            .find(|r| r.path().as_str() == resource)
            .ok_or(super::super::SkillServiceError::NotInstalled)?
            .untrusted_text();
        let range = if resource == "SKILL.md" {
            resolved.skill.body_offset()..original.len()
        } else {
            0..original.len()
        };
        let snapshot = self.pin_skill_snapshot(id, &resolved, cancel)?;
        let mut budget = turn
            .budget
            .lock()
            .map_err(|_| super::super::receipts::invalid())?;
        let mut result = SkillLoadResult::Loaded;
        let mut text = String::new();
        let mut detections = 0;
        if budget.reads >= 8 || (!budget.packages.contains(&snapshot) && budget.packages.len() >= 4)
        {
            result = SkillLoadResult::Limit;
        } else {
            let tainted = irmind_domain::TaintedSkillResource::new(
                name.clone(),
                resolved.skill.metadata().version().clone(),
                package,
                resource,
                range.clone(),
            )?;
            let screened = self.guard.screen(tainted.untrusted_text())?;
            detections = u32::try_from(screened.detections.len())
                .map_err(|_| super::super::receipts::invalid())?;
            if detections > 0 {
                result = SkillLoadResult::Blocked;
            } else if budget.bytes + screened.text.len() > 64 * 1024
                || screened.text.len() > turn.read_limit
            {
                result = SkillLoadResult::Limit;
            } else {
                text = screened.text;
            }
        }
        let receipt = SkillLoadV1::new(SkillReadReceipt {
            snapshot,
            turn: nonce,
            call,
            resource,
            range,
            guard: &self.guard.fingerprint(),
            text: text.clone(),
            detections,
            result,
        })?;
        if matches!(result, SkillLoadResult::Loaded | SkillLoadResult::Blocked) {
            budget.reads += 1;
            budget.bytes += text.len();
            budget.packages.insert(snapshot);
        }
        let active = (result == SkillLoadResult::Loaded).then(|| super::ActiveSkill {
            name: name.clone(),
            package: *package.hash(),
            tools: resolved.skill.metadata().tools().clone(),
        });
        let output = skill_read_output(&resolved, name, resource, &text, result);
        Ok(PreparedSkillRead {
            receipt,
            output,
            active,
        })
    }

    pub(crate) fn failed_skill_result(
        &self,
        id: &CaseId,
        error: AppError,
    ) -> Result<String, AppError> {
        use crate::SkillServiceError::{ContentBlocked, NotInstalled, Storage, StorageMismatch};
        let (kind, message) = match error {
            AppError::SkillService(ContentBlocked | NotInstalled | StorageMismatch) => (
                AuditEventKind::Denied,
                "The approved methodology was blocked, unavailable or changed. No methodology was exposed.",
            ),
            AppError::SkillService(Storage) => (
                AuditEventKind::ToolError,
                "The approved methodology could not be loaded or recorded. No methodology was exposed.",
            ),
            AppError::Cancelled => (AuditEventKind::Cancelled, "The skill read was cancelled."),
            fatal => return Err(fatal),
        };
        self.audit(
            id,
            AuditOrigin::System,
            kind,
            "skill read failed; no methodology was exposed",
            None,
        )?;
        if kind == AuditEventKind::Cancelled {
            return Err(AppError::Cancelled);
        }
        Ok(message.into())
    }
    fn audit_skill_load(&self, id: &CaseId, receipt: &SkillLoadV1) -> Result<(), AppError> {
        let services = self
            .skills
            .as_ref()
            .ok_or(super::super::SkillServiceError::NotInstalled)?;
        let mut agent = self.local_handle();
        agent.signer = services.agent.clone();
        agent.mode = ExecutionMode::Unattended;
        agent.audit(
            id,
            AuditOrigin::Agent,
            AuditEventKind::SkillLoadV1,
            &receipt.encode()?,
            None,
        )?;
        Ok(())
    }
    pub(crate) fn pin_skill_snapshot(
        &self,
        id: &CaseId,
        resolved: &ResolvedSkill,
        cancel: &crate::CancellationToken,
    ) -> Result<crate::SkillSnapshotId, AppError> {
        if self.signer.actor() != Actor::Analyst {
            return Err(super::super::receipts::invalid());
        }
        let services = self
            .skills
            .as_ref()
            .ok_or(super::super::SkillServiceError::NotInstalled)?;
        let entries = self.audit_log.entries(id)?;
        let identity = resolved.snapshot.identity()?;
        let mut state = SkillReceiptVerifier::default();
        for entry in &entries {
            state.accept(entry, services.compiler.as_ref())?;
        }
        self.pin_catalog_proof(id, resolved, &state, cancel)?;
        if state
            .snapshots()
            .any(|s| s.identity().ok() == Some(identity))
        {
            return Ok(identity);
        }
        let entry = self.signed_entry(
            id,
            AuditOrigin::Analyst,
            AuditEventKind::SkillSnapshotV2,
            &resolved.snapshot.encode()?,
            None,
        )?;
        state.accept(&entry, services.compiler.as_ref())?;
        self.audit_log.append(&entry)?;
        Ok(identity)
    }
}

fn skill_read_output(
    resolved: &ResolvedSkill,
    name: &SkillName,
    resource: &str,
    text: &str,
    result: SkillLoadResult,
) -> String {
    if result == SkillLoadResult::Loaded {
        format!(
            "Skill {} · version {} · package {} · resource {}\n{}",
            name.as_str(),
            resolved.skill.metadata().version().as_str(),
            crate::hex(resolved.skill.package().hash().as_bytes()),
            resource,
            text
        )
    } else {
        format!("Skill content unavailable: {result:?}. No methodology was exposed.")
    }
}
