use crate::AppError;

pub const LEGACY_CONTEXT_BYTES: usize = 48_000;
pub const MAX_REQUEST_BYTES: usize = 512_000;
pub const MAX_REQUEST_INPUT_TOKENS: u64 = 128_000;

/// The provider's published context window and output ceiling. Neither is
/// the configured output reservation for a particular request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProviderContextWindow {
    pub tokens: u64,
    pub maximum_output_tokens: u64,
    pub documentation: &'static str,
    pub reviewed_on: &'static str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ModelContextProfile {
    pub provider: Option<ProviderContextWindow>,
    pub history_bytes: usize,
}

impl Default for ModelContextProfile {
    fn default() -> Self {
        Self {
            provider: None,
            history_bytes: LEGACY_CONTEXT_BYTES,
        }
    }
}

impl ModelContextProfile {
    pub fn configured(mut self, bytes: Option<&str>) -> Result<Self, AppError> {
        if let Some(bytes) = bytes {
            self.history_bytes = bytes
                .parse::<usize>()
                .ok()
                .filter(|value| (LEGACY_CONTEXT_BYTES..=MAX_REQUEST_BYTES).contains(value))
                .ok_or_else(|| {
                    AppError::Model(
                        "IRMIND_MODEL_CONTEXT_BYTES must be an integer from 48000 to 512000."
                            .into(),
                    )
                })?;
        }
        Ok(self)
    }

    pub const fn input_token_limit(self) -> u64 {
        match self.provider {
            Some(window) => {
                let input = window.tokens.saturating_sub(window.maximum_output_tokens);
                if input < MAX_REQUEST_INPUT_TOKENS {
                    input
                } else {
                    MAX_REQUEST_INPUT_TOKENS
                }
            }
            None => MAX_REQUEST_INPUT_TOKENS,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_override_has_separate_byte_and_token_ceilings() -> Result<(), AppError> {
        let unknown = ModelContextProfile::default();
        assert_eq!(unknown.history_bytes, 48_000);
        assert!(unknown.configured(Some("512001")).is_err());
        assert_eq!(
            unknown.configured(Some("192000"))?.input_token_limit(),
            128_000
        );
        let known = ModelContextProfile {
            provider: Some(ProviderContextWindow {
                tokens: 100_000,
                maximum_output_tokens: 32_000,
                documentation: "synthetic",
                reviewed_on: "2025-01-01",
            }),
            ..unknown
        };
        assert_eq!(known.input_token_limit(), 68_000);
        Ok(())
    }
}
