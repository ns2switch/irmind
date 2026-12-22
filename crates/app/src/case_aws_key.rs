use crate::{AppError, CaseId, SecretBackend, case_email::case_hmac_sha256};
use secrecy::{ExposeSecret as _, SecretString, zeroize::Zeroizing};

/// Authenticated `CloudTrail` paths that may carry an access-key identifier.
pub const AWS_ACCESS_KEY_FIELDS: &[&str] = &[
    "userIdentity.accessKeyId",
    "requestParameters.accessKeyId",
    "responseElements.accessKey.accessKeyId",
    "responseElements.credentials.accessKeyId",
];

fn secret_name(case: &CaseId) -> String {
    format!(
        "CASE_AWSKEY_V1_{}",
        case.as_str().replace('-', "_").to_ascii_uppercase()
    )
}

/// Provision under the case lock. A missing key is never replaced during resolution.
pub fn provision_case_aws_key(
    backend: &dyn SecretBackend,
    case: &CaseId,
    random: impl FnOnce(&mut [u8]) -> bool,
) -> Result<(), AppError> {
    let name = secret_name(case);
    match backend.get(&name) {
        Ok(_) => return Ok(()),
        Err(AppError::SecretMissing) => {}
        Err(error) => return Err(error),
    }
    let mut key = Zeroizing::new([0u8; 32]);
    if !random(key.as_mut()) {
        return Err(AppError::Guard(
            "cannot provision case AWS key selector".into(),
        ));
    }
    backend.put(&name, &SecretString::from(hex::encode(key.as_ref())))
}

/// Domain-separated AWS identifier pseudonyms. Neither the keystore key nor
/// raw evidence is part of the capability's presentation.
pub struct CaseAwsKeyPseudonyms {
    case: uuid::Uuid,
    key: Zeroizing<[u8; 32]>,
}

impl CaseAwsKeyPseudonyms {
    pub fn from_keystore(backend: &dyn SecretBackend, case: &CaseId) -> Option<Self> {
        let secret = backend.get(&secret_name(case)).ok()?;
        let case = uuid::Uuid::parse_str(case.as_str()).ok()?;
        let mut key = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(secret.expose_secret().as_bytes(), key.as_mut()).ok()?;
        Some(Self { case, key })
    }

    pub fn marker(&self, identifier: &str) -> Option<String> {
        if !is_aws_access_key(identifier) {
            return None;
        }
        let tag = case_hmac_sha256(
            &self.key,
            &[
                b"irmind-case-aws-access-key-pseudonym-v1\0",
                self.case.as_bytes(),
                identifier.as_bytes(),
            ],
        );
        Some(format!("[AWSKEY_V1_{}]", hex::encode(&tag[..16])))
    }

    /// Check only a locally authenticated witness. An arbitrary well-formed
    /// token does not resolve unless there is a matching witness in this case.
    pub fn matches_witness(&self, alias: &str, authenticated_identifier: &str) -> bool {
        self.marker(authenticated_identifier)
            .is_some_and(|expected| expected == alias)
    }
}

pub(crate) fn is_aws_access_key(identifier: &str) -> bool {
    identifier.len() == 20
        && (identifier.starts_with("AKIA") || identifier.starts_with("ASIA"))
        && identifier
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte.is_ascii_uppercase())
}

pub(crate) fn is_aws_key_alias(value: &str) -> bool {
    value
        .strip_prefix("[AWSKEY_V1_")
        .and_then(|tag| tag.strip_suffix(']'))
        .is_some_and(|tag| {
            tag.len() == 32
                && tag
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
}

/// A verified identifier for explicit local analyst display. This value has no
/// debug, serialization, or ordinary tool-result representation.
pub struct AnalystCloudTrailKey {
    source: irmind_domain::EvidenceHash,
    index: usize,
    field: &'static str,
    identifier: SecretString,
}

impl AnalystCloudTrailKey {
    pub(crate) fn new(
        source: irmind_domain::EvidenceHash,
        index: usize,
        field: &'static str,
        identifier: &str,
    ) -> Self {
        Self {
            source,
            index,
            field,
            identifier: SecretString::from(identifier.to_owned()),
        }
    }

    pub fn display_to_local_analyst(&self) -> String {
        format!(
            "source={}#{} field={} value={}",
            self.source.as_str(),
            self.index,
            self.field,
            self.identifier.expose_secret()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aliases_are_stable_case_scoped_and_only_match_exact_witnesses() -> Result<(), &'static str> {
        let first = CaseAwsKeyPseudonyms {
            case: uuid::Uuid::from_u128(1),
            key: Zeroizing::new([5; 32]),
        };
        let other_case = CaseAwsKeyPseudonyms {
            case: uuid::Uuid::from_u128(2),
            key: Zeroizing::new([5; 32]),
        };
        let synthetic_key = "AKIA0000000000000000";
        let alias = first
            .marker(synthetic_key)
            .ok_or("missing synthetic key alias")?;
        assert_eq!(first.marker(synthetic_key).as_deref(), Some(alias.as_str()));
        assert!(first.matches_witness(&alias, synthetic_key));
        assert!(!other_case.matches_witness(&alias, synthetic_key));
        assert!(!first.matches_witness(
            "[AWSKEY_V1_00000000000000000000000000000000]",
            synthetic_key
        ));
        assert!(!first.matches_witness(&alias, "AKIA0000000000000001"));
        assert!(!alias.contains(synthetic_key));
        assert!(first.marker(&format!("{synthetic_key} extra")).is_none());
        Ok(())
    }
}
