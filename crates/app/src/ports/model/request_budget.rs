use crate::{AppError, CompletionRequest, FixedAppError, ModelOutputProfile};
use std::num::NonZeroU32;

const CASE_OUTPUT_MAX: u32 = 16_384;
const REQUEST_FRAMING: u64 = 512;
const ITEM_FRAMING: u64 = 64;

/// Bounds on the adapter's actual outgoing request. The output value must be
/// written to the provider's native limit parameter on the same request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ModelRequestBounds {
    pub input_tokens: u64,
    pub output_tokens: NonZeroU32,
}

impl ModelRequestBounds {
    pub fn output_limit(profile: ModelOutputProfile) -> Result<NonZeroU32, AppError> {
        profile.parameter_value()?;
        NonZeroU32::new(
            profile
                .maximum_output_tokens
                .map_or(CASE_OUTPUT_MAX, |v| v.get().min(CASE_OUTPUT_MAX)),
        )
        .ok_or_else(|| FixedAppError::PolicyModelTokenCountOverflow.into())
    }

    pub fn for_json(
        body: &serde_json::Value,
        request: &CompletionRequest,
        output_tokens: NonZeroU32,
    ) -> Result<Self, AppError> {
        // Counting serialized UTF-8 bytes overestimates tokenizers with byte
        // fallback. The adapter budget also includes provider message framing.
        let payload = serde_json::to_vec(body)
            .map_err(|_| AppError::Fixed(FixedAppError::PolicyModelTokenCountOverflow))?;
        let items = request.messages.len() as u64 + request.tools.len() as u64;
        let input_tokens = items
            .checked_mul(ITEM_FRAMING)
            .and_then(|value| value.checked_add(REQUEST_FRAMING))
            .and_then(|value| value.checked_add(payload.len() as u64))
            .ok_or(FixedAppError::PolicyModelTokenCountOverflow)?;
        Ok(Self {
            input_tokens,
            output_tokens,
        })
    }

    pub fn total(self) -> Result<u64, AppError> {
        self.input_tokens
            .checked_add(u64::from(self.output_tokens.get()))
            .ok_or_else(|| FixedAppError::PolicyModelTokenCountOverflow.into())
    }

    pub fn require_available(self, used_and_held: u64, ceiling: u64) -> Result<(), AppError> {
        if self.total()? > ceiling.saturating_sub(used_and_held) {
            return Err(FixedAppError::PolicyModelRequestExceedsBudget.into());
        }
        Ok(())
    }

    pub(crate) fn covers(self, usage: crate::ModelUsage) -> bool {
        usage.input_tokens <= self.input_tokens
            && usage.output_tokens <= u64::from(self.output_tokens.get())
    }
}
