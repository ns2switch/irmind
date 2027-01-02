use crate::{AppError, CompletionRequest, FixedAppError, ModelOutputProfile};
use std::num::NonZeroU32;

const CASE_OUTPUT_MAX: u32 = 16_384;
// Twice the measured P99 for tool replies (522) and final replies (3588),
// rounded up to 256-token increments with a 1024-token floor.
const TOOL_ENABLED_OUTPUT: u32 = 1_280;
const TOOL_FREE_OUTPUT: u32 = 7_424;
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
    pub fn output_limit(
        profile: ModelOutputProfile,
        request: &CompletionRequest,
        configured: bool,
    ) -> Result<NonZeroU32, AppError> {
        let default_limit = if configured {
            CASE_OUTPUT_MAX
        } else if request.tools.is_empty() {
            TOOL_FREE_OUTPUT
        } else {
            TOOL_ENABLED_OUTPUT
        };
        profile.parameter_value()?;
        NonZeroU32::new(
            profile
                .maximum_output_tokens
                .map_or(default_limit, |v| v.get().min(default_limit)),
        )
        .ok_or_else(|| FixedAppError::PolicyModelTokenCountOverflow.into())
    }

    /// Summaries only need short output. Limit reasoning and visible output
    /// together to reduce the risk of exceeding the existing SSE byte limit.
    pub fn summary_output_limit(
        profile: ModelOutputProfile,
        request: &CompletionRequest,
        configured: bool,
    ) -> Result<NonZeroU32, AppError> {
        let normal = Self::output_limit(profile, request, configured)?;
        let limit = normal.get().min(2_048);
        NonZeroU32::new(limit).ok_or_else(|| FixedAppError::PolicyModelTokenCountOverflow.into())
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
        if payload.len() > crate::MAX_REQUEST_BYTES {
            return Err(AppError::Model(
                "The serialized model request exceeds the byte limit.".into(),
            ));
        }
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

    pub(crate) fn serialized_bytes(self, request: &CompletionRequest) -> Option<u64> {
        let items = request.messages.len() as u64 + request.tools.len() as u64;
        let framing = items
            .checked_mul(ITEM_FRAMING)?
            .checked_add(REQUEST_FRAMING)?;
        self.input_tokens
            .checked_sub(framing)
            .filter(|bytes| *bytes != 0)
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
