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
            if self.provider.is_none() && self.history_bytes != LEGACY_CONTEXT_BYTES {
                return Err(AppError::Model(
                    "Unknown and local models use a 48000-byte history allowance.".into(),
                ));
            }
        }
        Ok(self)
    }

    pub const fn provider_input_limit(self) -> u64 {
        match self.provider {
            Some(window) => window.tokens.saturating_sub(window.maximum_output_tokens),
            None => MAX_REQUEST_INPUT_TOKENS,
        }
    }

    pub const fn input_token_limit(self) -> u64 {
        let provider = self.provider_input_limit();
        if provider < MAX_REQUEST_INPUT_TOKENS {
            provider
        } else {
            MAX_REQUEST_INPUT_TOKENS
        }
    }

    pub(crate) fn request_limit(self, ratio: InputTokenEstimate, percent: u64) -> u64 {
        let estimate_limit = ratio.bytes_for(MAX_REQUEST_INPUT_TOKENS * percent / 100);
        estimate_limit.min(self.provider_input_limit())
    }
}

/// A ceiling for the application's input estimate, separate from the
/// byte-for-byte provider safety check and the signed billing reservation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct InputTokenEstimate {
    tokens: u64,
    request_bytes: u64,
}

impl InputTokenEstimate {
    pub(crate) const BYTE_FOR_BYTE: Self = Self {
        tokens: 1,
        request_bytes: 1,
    };
    pub(crate) const TWO_BYTES: Self = Self {
        tokens: 1,
        request_bytes: 2,
    };

    pub(crate) fn observe(&mut self, tokens: u64, request_bytes: u64) {
        if request_bytes == 0 {
            return;
        }
        if u128::from(tokens) * u128::from(self.request_bytes)
            > u128::from(self.tokens) * u128::from(request_bytes)
        {
            *self = Self {
                tokens,
                request_bytes,
            };
        }
    }

    pub(crate) fn estimated_tokens(self, bytes: u64) -> u64 {
        u64::try_from(
            (u128::from(bytes) * u128::from(self.tokens)).div_ceil(u128::from(self.request_bytes)),
        )
        .unwrap_or(u64::MAX)
    }

    pub(crate) fn bytes_for(self, tokens: u64) -> u64 {
        u64::try_from(u128::from(tokens) * u128::from(self.request_bytes) / u128::from(self.tokens))
            .unwrap_or(u64::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_worse_observed_ratio_tightens_the_estimate() {
        let mut ratio = InputTokenEstimate::TWO_BYTES;
        ratio.observe(4, 10);
        assert_eq!(ratio.bytes_for(128_000), 256_000);
        ratio.observe(3, 5);
        assert_eq!(ratio.bytes_for(128_000), 213_333);
        ratio.observe(3, 5);
        assert_eq!(ratio.bytes_for(128_000), 213_333);
    }

    #[test]
    fn context_override_has_separate_byte_and_token_ceilings() -> Result<(), AppError> {
        let unknown = ModelContextProfile::default();
        assert_eq!(unknown.history_bytes, 48_000);
        assert!(unknown.configured(Some("512001")).is_err());
        assert!(unknown.configured(Some("192000")).is_err());
        assert_eq!(
            unknown.configured(Some("48000"))?.input_token_limit(),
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
