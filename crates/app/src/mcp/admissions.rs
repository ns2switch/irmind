use super::{AuthenticatedMcpAdmission, McpAdmission, McpError, McpRetirement};
use crate::{
    Actor, AppError, CancellationToken, Engine, SignedOperation, Verifier, hex, run_async,
};

/// Resolves current admission metadata. Historical proofs in V12 do not
/// establish that the admission is still active.
pub trait McpAdmissionStore: Send + Sync {
    fn active_admission(&self, _hash: [u8; 32]) -> Result<AuthenticatedMcpAdmission, AppError> {
        Err(McpError::Unavailable.into())
    }
}

impl McpAdmissionStore for Engine<'_> {
    fn active_admission(&self, hash: [u8; 32]) -> Result<AuthenticatedMcpAdmission, AppError> {
        let _lock = self.audit_log.lock_global_operations()?;
        self.active_mcp_admission_unlocked(hash)
    }
}

impl Engine<'_> {
    /// Admit the exact descriptors reviewed by the analyst. The provisional
    /// signature stays in the host until enumeration confirms the same set.
    pub fn admit_mcp(
        &self,
        admission: &McpAdmission,
        cancel: &CancellationToken,
    ) -> Result<SignedOperation, AppError> {
        self.require_attended_analyst("admit local MCP server")?;
        let runtime = self.mcp_runtime.as_ref().ok_or(McpError::Unavailable)?;
        let projection = hex(&super::case_row_projection_digest());
        if admission.policy != self.policy_fingerprint
            || admission
                .tools
                .iter()
                .any(|tool| tool.projection != projection)
        {
            return Err(McpError::Admission.into());
        }

        let _lock = self.audit_log.lock_global_operations()?;
        let entry = self.sign_global_operation_unlocked(admission.payload()?)?;
        let analyst = self.verifier.trusted_public_key(&Actor::Analyst)?;
        let approved = McpAdmission::authenticate(&entry, self.verifier.as_ref(), &analyst)?;
        run_async(runtime.validate_admission(&approved, cancel))?;
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        self.audit_log.append_global_operation(&entry)?;
        Ok(entry)
    }

    /// Retire the exact active admission. Existing case proofs remain valid.
    pub fn retire_mcp(&self, hash: [u8; 32], reason: String) -> Result<(), AppError> {
        self.require_attended_analyst("retire local MCP server")?;
        let _lock = self.audit_log.lock_global_operations()?;
        self.active_mcp_admission_unlocked(hash)?;
        let retirement = McpRetirement {
            version: 1,
            admission: hex(&hash),
            reason,
        };
        self.append_global_operation_unlocked(retirement.payload()?)
    }

    pub(super) fn active_mcp_admission_unlocked(
        &self,
        hash: [u8; 32],
    ) -> Result<AuthenticatedMcpAdmission, AppError> {
        let operations = self.audit_log.global_operations()?;
        self.verify_global_operation_entries(&operations)?;
        let analyst = self.verifier.trusted_public_key(&Actor::Analyst)?;
        active_from_verified_operations(&operations, hash, self.verifier.as_ref(), &analyst)
            .map_err(Into::into)
    }
}

fn active_from_verified_operations(
    operations: &[SignedOperation],
    hash: [u8; 32],
    verifier: &dyn Verifier,
    analyst: &[u8],
) -> Result<AuthenticatedMcpAdmission, McpError> {
    let position = operations
        .iter()
        .position(|operation| operation.hash == hash)
        .ok_or(McpError::Unavailable)?;
    let admitted = McpAdmission::authenticate(&operations[position], verifier, analyst)?;
    let encoded = hex(&hash);
    for operation in &operations[position + 1..] {
        if operation
            .operation
            .starts_with(super::records::RETIREMENT_PREFIX)
        {
            let retirement = McpRetirement::authenticate(operation, verifier, analyst)?;
            if retirement.admission == encoded {
                return Err(McpError::Retired);
            }
        }
    }
    Ok(admitted)
}
