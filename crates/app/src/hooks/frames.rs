use super::{HookAdmission, HookError};
use crate::{ContentGuard, canonical_j};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Serialize)]
pub struct HookRequest<'a> {
    version: u8,
    invocation: &'a str,
    phase: u8,
    tool: &'a str,
    action: &'a str,
    fields: BTreeMap<&'a str, serde_json::Value>,
}

impl<'a> HookRequest<'a> {
    pub fn before(invocation: &'a str, tool: &'a str, action: &'a str) -> Self {
        Self {
            version: 1,
            invocation,
            phase: 0,
            tool,
            action,
            fields: BTreeMap::new(),
        }
    }

    pub fn after(invocation: &'a str, tool: &'a str, action: &'a str, completed: bool) -> Self {
        Self {
            phase: 1,
            fields: BTreeMap::from([("completed", completed.into())]),
            ..Self::before(invocation, tool, action)
        }
    }

    pub fn status(invocation: &'a str, tool_calls: u64, model_tokens: u64) -> Self {
        Self {
            phase: 2,
            fields: BTreeMap::from([
                ("model_tokens", model_tokens.into()),
                ("tool_calls", tool_calls.into()),
            ]),
            ..Self::before(invocation, "", super::records::ZERO_HASH)
        }
    }

    pub fn canonical(&self, admission: &HookAdmission) -> Result<Vec<u8>, HookError> {
        admission.payload()?;
        if !super::records::uuid(self.invocation)
            || !super::records::digest(self.action)
            || (self.phase != 2 && self.action == super::records::ZERO_HASH)
            || (self.phase != 2 && !admission.tools.iter().any(|name| name == self.tool))
            || !matches!((admission.mode, self.phase), (0 | 1, 0) | (2, 1) | (3, 2))
        {
            return Err(HookError::Record);
        }
        canonical_j::typed_body(self, admission.max_input_bytes as usize)
            .map_err(|_| HookError::Record)
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HookResponse {
    version: u8,
    invocation: String,
    decision: u8,
    text: String,
}

impl HookResponse {
    pub fn guarded(
        bytes: &[u8],
        request: &HookRequest<'_>,
        admission: &HookAdmission,
        guard: &dyn ContentGuard,
    ) -> Result<Self, HookError> {
        let maximum = admission.max_output_bytes as usize;
        if bytes.len() > maximum {
            return Err(HookError::Record);
        }
        let mut response: Self = serde_json::from_slice(bytes).map_err(|_| HookError::Record)?;
        if response.version != 1
            || response.invocation != request.invocation
            || response.decision > 2
            || (response.decision == 2 && admission.mode != 0)
            || response.text.chars().any(terminal_control)
            || response.canonical(maximum)? != bytes
        {
            return Err(HookError::Record);
        }
        response.text = guard
            .screen(&response.text)
            .map_err(|_| HookError::Record)?
            .text;
        if response.text.chars().any(terminal_control)
            || (admission.mode == 3 && response.text.len() > 256)
        {
            return Err(HookError::Record);
        }
        response.canonical(maximum)?;
        Ok(response)
    }

    pub fn canonical(&self, maximum: usize) -> Result<Vec<u8>, HookError> {
        canonical_j::typed_body(self, maximum).map_err(|_| HookError::Record)
    }

    pub fn decision(&self) -> u8 {
        self.decision
    }

    pub fn text(&self) -> &str {
        &self.text
    }
}

fn terminal_control(character: char) -> bool {
    character.is_control() || matches!(character, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}
