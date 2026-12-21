use crate::{AppError, CaseId, SecretBackend};
use secrecy::{ExposeSecret as _, SecretString, zeroize::Zeroizing};
use sha2::{Digest as _, Sha256};

fn secret_name(case: &CaseId) -> String {
    format!(
        "CASE_EMAIL_V1_{}",
        case.as_str().replace('-', "_").to_ascii_uppercase()
    )
}

/// Provision only for a newly created case while the case lock is held.
pub fn provision_case_email_key(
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
        return Err(AppError::Guard("cannot provision case email key".into()));
    }
    backend.put(&name, &SecretString::from(hex::encode(key.as_ref())))
}

/// A short-lived capability. It can produce scoped markers and cannot return
/// the keystore key or the canonical address.
pub struct CaseEmailPseudonyms {
    case: uuid::Uuid,
    key: Zeroizing<[u8; 32]>,
}

impl CaseEmailPseudonyms {
    pub fn from_keystore(backend: &dyn SecretBackend, case: &CaseId) -> Option<Self> {
        let case_uuid = uuid::Uuid::parse_str(case.as_str()).ok()?;
        let secret = backend.get(&secret_name(case)).ok()?;
        let mut key = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(secret.expose_secret().as_bytes(), key.as_mut()).ok()?;
        Some(Self {
            case: case_uuid,
            key,
        })
    }

    /// The caller identifies a complete, isolated email span in an already
    /// inspected value and rejects any overlap with another guard rule.
    pub fn marker(&self, address: &str) -> Option<String> {
        let (local, domain) = address.split_once('@')?;
        if !valid_address(local, domain) {
            return None;
        }
        let domain = domain.to_ascii_lowercase();
        let size = u16::try_from(address.len()).ok()?.to_be_bytes();
        let tag = case_hmac_sha256(
            &self.key,
            &[
                b"irmind-case-email-pseudonym-v1\0",
                self.case.as_bytes(),
                &size,
                local.as_bytes(),
                b"@",
                domain.as_bytes(),
            ],
        );
        Some(format!("[EMAIL_V1_{}]", hex::encode(&tag[..10])))
    }
}

/// Reuse the `EMAIL_V1` HMAC construction without sharing keys or domains.
pub(crate) fn case_hmac_sha256(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut ipad = Zeroizing::new([0x36; 64]);
    let mut opad = Zeroizing::new([0x5c; 64]);
    for ((i, o), key) in ipad.iter_mut().zip(opad.iter_mut()).zip(key) {
        *i ^= *key;
        *o ^= *key;
    }
    let mut inner = Sha256::new();
    inner.update(ipad.as_ref());
    for bytes in parts {
        inner.update(bytes);
    }
    let digest: [u8; 32] = inner.finalize().into();
    let digest = Zeroizing::new(digest);
    let mut outer = Sha256::new();
    outer.update(opad.as_ref());
    outer.update(digest.as_ref());
    outer.finalize().into()
}

fn valid_address(local: &str, domain: &str) -> bool {
    if local.is_empty() || local.len() > 64 || local.len() + 1 + domain.len() > 254 {
        return false;
    }
    let atom = |b: u8| b.is_ascii_alphanumeric() || b"_%+-".contains(&b);
    local
        .split('.')
        .all(|part| !part.is_empty() && part.bytes().all(atom))
        && domain.contains('.')
        && domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use std::{collections::BTreeMap, sync::Mutex};

    #[derive(Default)]
    struct Secrets(Mutex<BTreeMap<String, SecretString>>);

    impl SecretBackend for Secrets {
        fn manifest(&self) -> &'static crate::KeystoreManifest {
            static MANIFEST: crate::KeystoreManifest = crate::KeystoreManifest {
                id: "synthetic",
                capabilities: &[],
                interactive_unlock: false,
                headless: true,
                network: false,
                config_fields: &[],
            };
            &MANIFEST
        }
        fn get(&self, name: &str) -> Result<SecretString, AppError> {
            self.0
                .lock()
                .map_err(|_| AppError::SecretMissing)?
                .get(name)
                .cloned()
                .ok_or(AppError::SecretMissing)
        }
        fn put(&self, name: &str, secret: &SecretString) -> Result<(), AppError> {
            self.0
                .lock()
                .map_err(|_| AppError::SecretMissing)?
                .insert(name.to_owned(), secret.clone());
            Ok(())
        }
        fn delete(&self, name: &str) -> Result<(), AppError> {
            self.0
                .lock()
                .map_err(|_| AppError::SecretMissing)?
                .remove(name);
            Ok(())
        }
    }

    #[test]
    fn existing_or_disabled_keys_are_not_replaced_and_reading_never_creates_one()
    -> Result<(), AppError> {
        let case = CaseId::parse("00000000-0000-4000-8000-000000000001")
            .map_err(|_| AppError::InvalidCaseId)?;
        let keystore = Secrets::default();
        assert!(CaseEmailPseudonyms::from_keystore(&keystore, &case).is_none());
        assert!(matches!(
            keystore.get(&secret_name(&case)),
            Err(AppError::SecretMissing)
        ));
        provision_case_email_key(&keystore, &case, |bytes| {
            bytes.fill(1);
            true
        })?;
        let address = "analyst@example.invalid";
        let marker = |keystore: &Secrets| {
            CaseEmailPseudonyms::from_keystore(keystore, &case)
                .and_then(|tagger| tagger.marker(address))
        };
        let before = marker(&keystore);
        assert!(before.is_some());
        provision_case_email_key(&keystore, &case, |_| false)?;
        assert_eq!(before, marker(&keystore));
        keystore.put(
            &secret_name(&case),
            &SecretString::from("disabled".to_owned()),
        )?;
        provision_case_email_key(&keystore, &case, |_| false)?;
        assert!(marker(&keystore).is_none());
        Ok(())
    }

    #[test]
    fn approved_case_email_hmac_vectors() -> Result<(), Box<dyn std::error::Error>> {
        let vectors: Vec<Value> = serde_json::from_str(include_str!(
            "../../../docs/development/case-email-pseudonym-vectors.json"
        ))?;
        let expected = vectors
            .iter()
            .filter(|row| row["canonical_address"].is_string());
        assert_eq!(expected.clone().count(), 5);
        for row in expected {
            let input = row["input"].as_str().ok_or("missing input")?;
            let address = input.strip_prefix("--notify ").unwrap_or(input);
            let mut key = Zeroizing::new([0u8; 32]);
            hex::decode_to_slice(
                row["test_key_hex"].as_str().ok_or("missing fixture key")?,
                key.as_mut(),
            )?;
            let tagger = CaseEmailPseudonyms {
                case: uuid::Uuid::parse_str(
                    row["case_uuid"].as_str().ok_or("missing fixture case")?,
                )?,
                key,
            };
            assert_eq!(tagger.marker(address).as_deref(), row["pseudonym"].as_str());
            assert!(tagger.marker("x..y@example.invalid").is_none());
        }
        Ok(())
    }
}
