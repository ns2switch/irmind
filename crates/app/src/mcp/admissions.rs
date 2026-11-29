use super::{AuthenticatedMcpAdmission, McpAdmission, McpError, McpRetirement};
use crate::{Actor, AppError, Engine, SignedOperation, Verifier, hex};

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
