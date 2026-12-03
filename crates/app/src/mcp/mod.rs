//! Bounded local MCP protocol and approved signed record codecs.
mod admissions;
mod journal;
mod proofs;
mod protocol;
mod records;
mod runtime;
mod schema;

pub use admissions::McpAdmissionStore;
pub use journal::McpJournal;
pub(crate) use proofs::PendingRuntimeProof;
pub use proofs::{RuntimeAdmissionProofs, read_runtime_proofs, write_runtime_proofs};
pub use protocol::{McpProtocol, McpResponse, McpToolDescriptor};
pub use records::{
    AuthenticatedMcpAdmission, McpAdmission, McpAdmittedTool, McpCall, McpOutcome, McpRetirement,
};
pub use runtime::{
    AdmittedLocalProgram, ConstrainedLocalRunner, LocalSession, McpRuntime,
    case_row_projection_digest,
};
pub use schema::{McpArguments, McpInputSchema};

pub const PROTOCOL_REVISION: &str = "2025-11-25";
pub const MAX_FRAME_BYTES: usize = 64 * 1024;
pub const MAX_TOOLS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum McpError {
    #[error("invalid or oversized local MCP frame")]
    Frame,
    #[error("local MCP server sent an unexpected message")]
    Protocol,
    #[error("local MCP server uses an unsupported protocol revision")]
    Revision,
    #[error("local MCP tool descriptor or arguments are outside the allowed schema")]
    Schema,
    #[error("local MCP tool list differs from the signed admission")]
    Admission,
    #[error("invalid signed local MCP record")]
    Record,
    #[error("invalid local MCP admission proof in export")]
    Proof,
    #[error("local MCP admission is unavailable")]
    Unavailable,
    #[error("local MCP row falls outside the approved case scope")]
    Scope,
    #[error("local MCP case admission proof limit reached")]
    Capacity,
    #[error("local MCP admission was retired by the analyst")]
    Retired,
}

impl McpError {
    pub(crate) const fn is_admission_denial(self) -> bool {
        matches!(
            self,
            Self::Admission
                | Self::Scope
                | Self::Schema
                | Self::Unavailable
                | Self::Retired
                | Self::Capacity
        )
    }
}

fn tool_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
