use super::{MAX_TOOLS, McpError, PROTOCOL_REVISION, tool_name};
use crate::{Actor, SignedOperation, Verifier, canonical_j, sha256};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

const ADMISSION: &str = "irmind-mcp-admission-v1";
const RETIREMENT: &str = "irmind-mcp-retirement-v1";
pub(super) const RETIREMENT_PREFIX: &str = "irmind-mcp-retirement-v1:";
const CALL: &str = "irmind-mcp-call-v1";
const MAX_BODY: usize = 256 * 1024;

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct McpAdmittedTool {
    pub name: String,
    pub descriptor: String,
    pub projection: String,
    pub risk: u8,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct McpAdmission {
    pub version: u8,
    pub id: String,
    pub program: String,
    pub runtime: String,
    pub protocol: String,
    pub policy: String,
    pub tools: Vec<McpAdmittedTool>,
}

/// An admission authenticated with the Analyst key trusted by the case.
/// Loading it from export proves the original admission, not current activation.
#[derive(Debug)]
pub struct AuthenticatedMcpAdmission {
    hash: [u8; 32],
    body: McpAdmission,
}

impl AuthenticatedMcpAdmission {
    pub fn hash(&self) -> [u8; 32] {
        self.hash
    }

    pub fn body(&self) -> &McpAdmission {
        &self.body
    }

    #[cfg(test)]
    pub(super) fn synthetic(body: McpAdmission) -> Self {
        Self {
            hash: [0; 32],
            body,
        }
    }
}

impl McpAdmission {
    fn validate(&self) -> Result<(), McpError> {
        if self.version != 1
            || !uuid(&self.id)
            || self.protocol != PROTOCOL_REVISION
            || ![&self.program, &self.runtime, &self.policy]
                .into_iter()
                .all(|hash| digest(hash))
            || self.tools.is_empty()
            || self.tools.len() > MAX_TOOLS
            || self
                .tools
                .windows(2)
                .any(|pair| pair[0].name >= pair[1].name)
            || self.tools.iter().any(|tool| {
                !tool_name(&tool.name)
                    || !digest(&tool.descriptor)
                    || !digest(&tool.projection)
                    || tool.risk != 0
            })
        {
            return Err(McpError::Record);
        }
        Ok(())
    }

    pub fn from_payload(payload: &str) -> Result<Self, McpError> {
        let value: Self = decode(ADMISSION, payload)?;
        value.validate()?;
        Ok(value)
    }

    pub fn payload(&self) -> Result<String, McpError> {
        self.validate()?;
        encode(ADMISSION, self)
    }

    pub fn identity(&self) -> Result<[u8; 32], McpError> {
        self.validate()?;
        let mut preimage = ADMISSION.as_bytes().to_vec();
        preimage.push(0);
        preimage.extend(body(self)?);
        Ok(sha256(&preimage))
    }

    pub fn authenticate(
        operation: &SignedOperation,
        verifier: &dyn Verifier,
        analyst: &[u8],
    ) -> Result<AuthenticatedMcpAdmission, McpError> {
        verify_operation(operation, verifier, analyst)?;
        let body = Self::from_payload(&operation.operation)?;
        Ok(AuthenticatedMcpAdmission {
            hash: operation.hash,
            body,
        })
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct McpRetirement {
    pub version: u8,
    pub admission: String,
    pub reason: String,
}

impl McpRetirement {
    fn validate(&self) -> Result<(), McpError> {
        if self.version != 1
            || !digest(&self.admission)
            || self.reason.is_empty()
            || self.reason.len() > 128
            || self.reason.chars().any(char::is_control)
        {
            return Err(McpError::Record);
        }
        Ok(())
    }

    pub fn from_payload(payload: &str) -> Result<Self, McpError> {
        let value: Self = decode(RETIREMENT, payload)?;
        value.validate()?;
        Ok(value)
    }

    pub fn payload(&self) -> Result<String, McpError> {
        self.validate()?;
        encode(RETIREMENT, self)
    }

    pub fn authenticate(
        operation: &SignedOperation,
        verifier: &dyn Verifier,
        analyst: &[u8],
    ) -> Result<Self, McpError> {
        verify_operation(operation, verifier, analyst)?;
        Self::from_payload(&operation.operation)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpOutcome {
    Complete,
    ServerDenied,
    ProtocolFailure,
    Timeout,
    Cancelled,
}

impl McpOutcome {
    pub const fn code(self) -> u8 {
        match self {
            Self::Complete => 0,
            Self::ServerDenied => 1,
            Self::ProtocolFailure => 2,
            Self::Timeout => 3,
            Self::Cancelled => 4,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct McpCall {
    pub version: u8,
    pub case_id: String,
    pub admission: String,
    pub call_id: String,
    pub tool: String,
    pub proposal: String,
    pub dispatch: String,
    pub result: Option<String>,
    pub outcome: u8,
}

impl McpCall {
    fn validate(&self) -> Result<(), McpError> {
        if self.version != 1
            || !uuid(&self.case_id)
            || !tool_name(&self.tool)
            || self.call_id.is_empty()
            || self.call_id.len() > 128
            || !self
                .call_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
            || ![&self.admission, &self.proposal, &self.dispatch]
                .into_iter()
                .all(|hash| digest(hash))
            || self.result.as_deref().is_some_and(|hash| !digest(hash))
            || self.outcome > McpOutcome::Cancelled.code()
            || (self.outcome == McpOutcome::Complete.code() && self.result.is_none())
        {
            return Err(McpError::Record);
        }
        Ok(())
    }

    pub fn from_payload(payload: &str) -> Result<Self, McpError> {
        let value: Self = decode(CALL, payload)?;
        value.validate()?;
        Ok(value)
    }

    pub fn payload(&self) -> Result<String, McpError> {
        self.validate()?;
        encode(CALL, self)
    }
}

fn verify_operation(
    operation: &SignedOperation,
    verifier: &dyn Verifier,
    analyst: &[u8],
) -> Result<(), McpError> {
    if operation.seq == 0
        || (operation.seq == 1 && operation.prev != [0; 32])
        || analyst.len() != 32
        || operation.sig.len() != 64
        || operation.case_id != crate::GLOBAL_OPERATION_SCOPE
        || operation.actor != Actor::Analyst
        || operation.public_key != analyst
        || sha256(&operation.canonical()) != operation.hash
    {
        return Err(McpError::Record);
    }
    verifier
        .verify(analyst, &operation.hash, &operation.sig)
        .map_err(|_| McpError::Record)
}

fn body(value: &impl Serialize) -> Result<Vec<u8>, McpError> {
    let mut value = serde_json::to_value(value).map_err(|_| McpError::Record)?;
    let bytes = canonical_j::encode(&mut value).map_err(|_| McpError::Record)?;
    if bytes.len() > MAX_BODY {
        return Err(McpError::Record);
    }
    Ok(bytes)
}

fn encode(domain: &str, value: &impl Serialize) -> Result<String, McpError> {
    Ok(format!("{domain}:{}", hex::encode(body(value)?)))
}

fn decode<T: DeserializeOwned + Serialize>(domain: &str, payload: &str) -> Result<T, McpError> {
    let (label, value) = payload.split_once(':').ok_or(McpError::Record)?;
    if label != domain || value.len() > MAX_BODY * 2 {
        return Err(McpError::Record);
    }
    let decoded = hex::decode(value).map_err(|_| McpError::Record)?;
    let item = serde_json::from_slice(&decoded).map_err(|_| McpError::Record)?;
    if hex::encode(body(&item)?) != value {
        return Err(McpError::Record);
    }
    Ok(item)
}

fn uuid(text: &str) -> bool {
    uuid::Uuid::parse_str(text).is_ok_and(|value| value.to_string() == text)
}

pub(super) fn digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
