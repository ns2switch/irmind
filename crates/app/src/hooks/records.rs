use crate::{Actor, SignedOperation, Verifier, canonical_j, sha256};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

const ADMISSION: &str = "irmind-hook-admission-v1";
const RETIREMENT: &str = "irmind-hook-retirement-v1";
const INVOCATION: &str = "irmind-hook-invocation-v1";
const MAX_BODY_BYTES: usize = 256 << 10;
const MAX_INPUT_BYTES: u32 = 16 << 10;
const MAX_OUTPUT_BYTES: u32 = 4 << 10;
const MAX_TIMEOUT_MS: u32 = 5_000;
pub(super) const ZERO_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum HookError {
    #[error("invalid signed local hook record")]
    Record,
    #[error("local hook or its authenticated runtime is unavailable")]
    Unavailable,
    #[error("Local hooks are supported only on Linux x86-64/arm64 in v0.8.")]
    UnsupportedPlatform,
    #[error("the required local hook blocked the tool. Review active hooks and their receipts.")]
    Blocked,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HookAdmission {
    pub version: u8,
    pub id: String,
    pub program: String,
    pub runtime: String,
    pub configuration: String,
    pub mode: u8,
    pub tools: Vec<String>,
    pub policy: String,
    pub max_input_bytes: u32,
    pub max_output_bytes: u32,
    pub timeout_ms: u32,
}

impl HookAdmission {
    pub fn configuration_digest(mode: u8) -> Result<String, HookError> {
        let fields: &[&str] = match mode {
            0 | 1 => &[],
            2 => &["completed"],
            3 => &["model_tokens", "tool_calls"],
            _ => return Err(HookError::Record),
        };
        let mut bytes = b"irmind-hook-configuration-v1\0".to_vec();
        bytes.extend(
            canonical_j::typed_body(&serde_json::json!({"fields": fields, "mode": mode}), 256)
                .map_err(|_| HookError::Record)?,
        );
        Ok(hex::encode(sha256(&bytes)))
    }

    fn validate(&self) -> Result<(), HookError> {
        if self.version != 1
            || !uuid(&self.id)
            || ![
                &self.program,
                &self.runtime,
                &self.configuration,
                &self.policy,
            ]
            .into_iter()
            .all(|hash| digest(hash))
            || self.mode > 3
            || (self.mode == 3) != self.tools.is_empty()
            || self.tools.len() > 32
            || self.tools.windows(2).any(|pair| pair[0] >= pair[1])
            || self.tools.iter().any(|name| !tool_identifier(name))
            || !(1..=MAX_INPUT_BYTES).contains(&self.max_input_bytes)
            || !(1..=MAX_OUTPUT_BYTES).contains(&self.max_output_bytes)
            || !(1..=MAX_TIMEOUT_MS).contains(&self.timeout_ms)
        {
            return Err(HookError::Record);
        }
        Ok(())
    }

    pub fn from_payload(payload: &str) -> Result<Self, HookError> {
        let value: Self = decode(ADMISSION, payload)?;
        value.validate()?;
        Ok(value)
    }

    pub fn payload(&self) -> Result<String, HookError> {
        self.validate()?;
        encode(ADMISSION, self)
    }

    pub fn identity(&self) -> Result<[u8; 32], HookError> {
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
    ) -> Result<Self, HookError> {
        verify_operation(operation, verifier, analyst)?;
        Self::from_payload(&operation.operation)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HookRetirement {
    pub version: u8,
    pub admission: String,
    pub reason: String,
}

impl HookRetirement {
    pub fn parse_admission_hash(value: &str) -> Result<[u8; 32], HookError> {
        if !digest(value) {
            return Err(HookError::Record);
        }
        hex::decode(value)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(HookError::Record)
    }

    fn validate(&self) -> Result<(), HookError> {
        if self.version != 1
            || !digest(&self.admission)
            || self.reason.len() > 128
            || self.reason.chars().any(char::is_control)
        {
            return Err(HookError::Record);
        }
        Ok(())
    }

    pub fn from_payload(payload: &str) -> Result<Self, HookError> {
        let value: Self = decode(RETIREMENT, payload)?;
        value.validate()?;
        Ok(value)
    }

    pub fn payload(&self) -> Result<String, HookError> {
        self.validate()?;
        encode(RETIREMENT, self)
    }

    pub fn authenticate(
        operation: &SignedOperation,
        verifier: &dyn Verifier,
        analyst: &[u8],
    ) -> Result<Self, HookError> {
        verify_operation(operation, verifier, analyst)?;
        Self::from_payload(&operation.operation)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HookInvocation {
    pub version: u8,
    pub case_id: String,
    pub invocation: String,
    pub admission: String,
    pub phase: u8,
    pub tool_action: String,
    pub outcome: u8,
    pub input: String,
    pub result: Option<String>,
}

impl HookInvocation {
    fn validate(&self) -> Result<(), HookError> {
        if self.version != 1
            || !uuid(&self.case_id)
            || !uuid(&self.invocation)
            || self.phase > 2
            || self.outcome > 6
            || (self.phase != 0 && self.outcome == 2)
            || [self.admission.as_str(), &self.tool_action, &self.input]
                .into_iter()
                .any(|hash| !digest(hash))
            || self.result.as_deref().is_some_and(|hash| !digest(hash))
            || (self.phase == 2) != (self.tool_action == ZERO_HASH)
            || (self.outcome <= 2) != self.result.is_some()
        {
            return Err(HookError::Record);
        }
        Ok(())
    }

    pub fn from_payload(payload: &str) -> Result<Self, HookError> {
        let value: Self = decode(INVOCATION, payload)?;
        value.validate()?;
        Ok(value)
    }

    pub fn payload(&self) -> Result<String, HookError> {
        self.validate()?;
        encode(INVOCATION, self)
    }
}

fn verify_operation(
    operation: &SignedOperation,
    verifier: &dyn Verifier,
    analyst: &[u8],
) -> Result<(), HookError> {
    if operation.seq == 0
        || (operation.seq == 1 && operation.prev != [0; 32])
        || analyst.len() != 32
        || operation.sig.len() != 64
        || operation.case_id != crate::GLOBAL_OPERATION_SCOPE
        || operation.actor != Actor::Analyst
        || operation.public_key != analyst
        || sha256(&operation.canonical()) != operation.hash
    {
        return Err(HookError::Record);
    }
    verifier
        .verify(analyst, &operation.hash, &operation.sig)
        .map_err(|_| HookError::Record)
}

fn body(value: &impl Serialize) -> Result<Vec<u8>, HookError> {
    canonical_j::typed_body(value, MAX_BODY_BYTES).map_err(|_| HookError::Record)
}

fn encode(domain: &str, value: &impl Serialize) -> Result<String, HookError> {
    canonical_j::payload(domain, value, MAX_BODY_BYTES).map_err(|_| HookError::Record)
}

fn decode<T: DeserializeOwned + Serialize>(domain: &str, payload: &str) -> Result<T, HookError> {
    canonical_j::read_payload(domain, payload, MAX_BODY_BYTES).map_err(|_| HookError::Record)
}

pub(super) fn uuid(text: &str) -> bool {
    uuid::Uuid::parse_str(text).is_ok_and(|value| value.to_string() == text)
}

pub(super) fn digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn tool_identifier(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn hook_records_reproduce_the_independent_vectors() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/development/v08-implementation-vectors/wire.json"
        )))
        .unwrap();
        let vector = &vectors["hooks"];
        let payload = vector["admission"]["payload"].as_str().unwrap();
        let admission = HookAdmission::from_payload(payload).unwrap();
        assert_eq!(admission.payload().unwrap(), payload);
        assert_eq!(
            hex::encode(admission.identity().unwrap()),
            vector["admission"]["identity_preimage"]["sha256"]
                .as_str()
                .unwrap()
        );
        let receipt = vector["invocation_receipt_sample"]["payload"]
            .as_str()
            .unwrap();
        let mut invocation = HookInvocation::from_payload(receipt).unwrap();
        assert_eq!(invocation.payload().unwrap(), receipt);
        invocation.phase = 1;
        assert_eq!(invocation.payload(), Err(HookError::Record));
    }
}
