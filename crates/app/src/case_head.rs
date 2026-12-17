//! Authentication and recovery rules for the local case head witness.
use crate::{AppError, CaseId, SecretBackend, SignedEntry};
use secrecy::{ExposeSecret as _, SecretString, zeroize::Zeroizing};
use sha2::{Digest, Sha256};

const RECORD_DOMAIN: &[u8] = b"irmind-case-head-record-v1\0";
const ENROLLMENT_DOMAIN: &[u8] = b"irmind-case-head-enrollment-v1\0";
const KEY_DOMAIN: &[u8] = b"irmind-case-head-key-v1\0";
const HEAD_SIZE: usize = 40;
const SINGLE_HEAD: usize = 1 + HEAD_SIZE;
const DOUBLE_HEAD: usize = 1 + 2 * HEAD_SIZE;
const TAG_SIZE: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CaseHead {
    pub sequence: u64,
    pub hash: [u8; 32],
}

impl From<&SignedEntry> for CaseHead {
    fn from(entry: &SignedEntry) -> Self {
        Self {
            sequence: entry.seq,
            hash: entry.hash,
        }
    }
}

impl CaseHead {
    fn encode(self, bytes: &mut Vec<u8>) {
        bytes.extend(self.sequence.to_be_bytes());
        bytes.extend(self.hash);
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let sequence = u64::from_be_bytes(bytes.get(..8)?.try_into().ok()?);
        let hash = bytes.get(8..HEAD_SIZE)?.try_into().ok()?;
        (sequence != 0).then_some(Self { sequence, hash })
    }
}

/// Status of the local witness after verification of the signed case.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CaseHeadObservation {
    First,
    Current,
    Recovered,
    Unavailable,
}

/// A pending record is replaced only once the database head has been verified.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CaseHeadRecord {
    Observed(CaseHead),
    Committed(CaseHead),
    Pending {
        previous: Option<CaseHead>,
        candidate: CaseHead,
    },
    DeletionPending {
        head: CaseHead,
        receipt_hash: [u8; 32],
    },
    Deleted(CaseHead),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeadRecovery {
    Current,
    Promote,
    Reconcile,
}

impl CaseHeadRecord {
    pub fn reconcile(self, verified: CaseHead) -> HeadRecovery {
        match self {
            Self::Observed(current) | Self::Committed(current) if current == verified => {
                HeadRecovery::Current
            }
            Self::Pending { candidate, .. } if candidate == verified => HeadRecovery::Promote,
            _ => HeadRecovery::Reconcile,
        }
    }

    fn encode(self, bytes: &mut Vec<u8>) {
        match self {
            Self::Observed(head) => {
                bytes.push(0);
                head.encode(bytes);
            }
            Self::Committed(head) => {
                bytes.push(1);
                head.encode(bytes);
            }
            Self::Pending {
                previous,
                candidate,
            } => {
                bytes.push(if previous.is_some() { 3 } else { 2 });
                candidate.encode(bytes);
                if let Some(head) = previous {
                    head.encode(bytes);
                }
            }
            Self::DeletionPending { head, receipt_hash } => {
                bytes.push(5);
                head.encode(bytes);
                bytes.extend(receipt_hash);
            }
            Self::Deleted(head) => {
                bytes.push(4);
                head.encode(bytes);
            }
        }
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let (&kind, payload) = bytes.split_first()?;
        let head = CaseHead::decode(payload)?;
        match (kind, payload.len()) {
            (0, HEAD_SIZE) => Some(Self::Observed(head)),
            (1, HEAD_SIZE) => Some(Self::Committed(head)),
            (2, HEAD_SIZE) if head.sequence == 1 => Some(Self::Pending {
                previous: None,
                candidate: head,
            }),
            (3, size) if size == 2 * HEAD_SIZE => {
                let previous = CaseHead::decode(&payload[HEAD_SIZE..])?;
                (previous.sequence < head.sequence).then_some(Self::Pending {
                    previous: Some(previous),
                    candidate: head,
                })
            }
            (4, HEAD_SIZE) => Some(Self::Deleted(head)),
            (5, size) if size == HEAD_SIZE + TAG_SIZE => Some(Self::DeletionPending {
                head,
                receipt_hash: payload[HEAD_SIZE..].try_into().ok()?,
            }),
            _ => None,
        }
    }
}

/// The root is a dedicated keystore secret, independent of all signing keys.
/// This capability exposes only operations on the case-head record.
pub struct CaseHeadAuthenticator {
    installation: [u8; 16],
    epoch: u64,
    key: Zeroizing<[u8; 32]>,
}

impl CaseHeadAuthenticator {
    #[must_use]
    pub fn derive(installation: [u8; 16], epoch: u64, root: &[u8; 32]) -> Self {
        // HKDF-SHA-256 extract followed by one expand block.
        let mut salt = [0; 32];
        salt[..16].copy_from_slice(&installation);
        let prk = Zeroizing::new(hmac_sha256(&salt, root));
        let mut info = KEY_DOMAIN.to_vec();
        info.extend(epoch.to_be_bytes());
        info.push(1);
        Self {
            installation,
            epoch,
            key: Zeroizing::new(hmac_sha256(&prk, &info)),
        }
    }

    pub fn authenticate(&self, id: &CaseId, head: CaseHeadRecord) -> Result<Vec<u8>, AppError> {
        let mut bytes = self.prefix(id)?;
        let start = bytes.len();
        head.encode(&mut bytes);
        if CaseHeadRecord::decode(&bytes[start..]) != Some(head) {
            return Err(invalid());
        }
        let tag = hmac_sha256(&self.key, &bytes);
        bytes.extend(tag);
        Ok(bytes)
    }

    pub fn verify(&self, id: &CaseId, bytes: &[u8]) -> Result<CaseHeadRecord, AppError> {
        let prefix = self.prefix(id)?;
        let payload = bytes.strip_prefix(prefix.as_slice()).ok_or_else(invalid)?;
        let length = payload.len().checked_sub(TAG_SIZE).ok_or_else(invalid)?;
        if !matches!(length, SINGLE_HEAD | DOUBLE_HEAD) && length != SINGLE_HEAD + TAG_SIZE {
            return Err(invalid());
        }
        let tag_offset = bytes.len() - TAG_SIZE;
        let expected = hmac_sha256(&self.key, &bytes[..tag_offset]);
        let difference = expected
            .iter()
            .zip(&bytes[tag_offset..])
            .fold(0, |diff, (a, b)| diff | (a ^ b));
        if difference != 0 {
            return Err(invalid());
        }
        CaseHeadRecord::decode(&payload[..length]).ok_or_else(invalid)
    }

    /// Only call while holding the installation key initialization lease.
    pub fn from_keystore(
        backend: &dyn SecretBackend,
        installation: [u8; 16],
        generate: Option<impl FnOnce(&mut [u8; 32]) -> Result<(), AppError>>,
    ) -> Result<Self, AppError> {
        let name = root_name(installation);
        let secret = match backend.get(&name) {
            Ok(secret) => secret,
            Err(AppError::SecretMissing) => {
                let key = RootKey::generate(1, generate.ok_or(AppError::SecretMissing)?)?;
                let secret = SecretString::from(key.encode());
                backend.put(&name, &secret)?;
                secret
            }
            Err(error) => return Err(error),
        };
        let (active, pending) = parse_keyring(secret.expose_secret())?;
        if pending.is_some() {
            return Err(AppError::Policy(
                "case head witness key rotation is pending".into(),
            ));
        }
        Ok(Self::derive(installation, active.epoch, &active.root))
    }

    /// The external witness cannot prove that a case has never been enrolled.
    /// Keep a separate marker in the keystore so deleting just the witness
    /// does not turn a verified case into an unobserved one.
    pub fn enrolled(&self, backend: &dyn SecretBackend, id: &CaseId) -> Result<bool, AppError> {
        let (name, value) = self.enrollment(id)?;
        match backend.get(&name) {
            Ok(marker) if marker.expose_secret() == value => Ok(true),
            Ok(_) => Err(invalid()),
            Err(AppError::SecretMissing) => Ok(false),
            Err(error) => Err(error),
        }
    }

    pub fn enroll(&self, backend: &dyn SecretBackend, id: &CaseId) -> Result<(), AppError> {
        let (name, marker) = self.enrollment(id)?;
        backend.put(&name, &SecretString::from(marker))
    }

    fn enrollment(&self, id: &CaseId) -> Result<(String, String), AppError> {
        let id = uuid::Uuid::parse_str(id.as_str()).map_err(|_| invalid())?;
        let mut digest = Sha256::new();
        digest.update(ENROLLMENT_DOMAIN);
        digest.update(self.installation);
        digest.update(id.as_bytes());
        let identity: [u8; 32] = digest.finalize().into();
        let name = format!(
            "CASE_HEAD_ENROLLED_V1_{}",
            hex::encode_upper(&identity[..20])
        );
        let marker = hex::encode(hmac_sha256(&self.key, &identity));
        Ok((name, marker))
    }

    fn prefix(&self, id: &CaseId) -> Result<Vec<u8>, AppError> {
        let mut bytes =
            Vec::with_capacity(RECORD_DOMAIN.len() + 16 + 8 + 16 + DOUBLE_HEAD + TAG_SIZE);
        bytes.extend(RECORD_DOMAIN);
        bytes.extend(self.installation);
        bytes.extend(self.epoch.to_be_bytes());
        let id = uuid::Uuid::parse_str(id.as_str()).map_err(|_| invalid())?;
        bytes.extend(id.as_bytes());
        Ok(bytes)
    }
}

/// Copy an installation's witness credentials after its authenticated inventory
/// is checked under exclusive maintenance. Keep the donor intact for recovery.
pub fn copy_installation_witness_secrets(
    source: &dyn SecretBackend,
    target: &dyn SecretBackend,
    installation: [u8; 16],
    enrolled_ids: &[CaseId],
) -> Result<(), AppError> {
    let name = root_name(installation);
    let secret = source.get(&name)?;
    let (active, pending) = parse_keyring(secret.expose_secret())?;
    if pending.is_some() {
        return Err(invalid());
    }
    let authenticator = CaseHeadAuthenticator::derive(installation, active.epoch, &active.root);
    if !destination_matches_or_is_empty(target, &name, &secret)? {
        return Err(invalid());
    }
    for id in enrolled_ids {
        let (marker_name, marker) = authenticator.enrollment(id)?;
        if !authenticator.enrolled(source, id)?
            || !destination_matches_or_is_empty(target, &marker_name, &SecretString::from(marker))?
        {
            return Err(invalid());
        }
    }
    for id in enrolled_ids {
        authenticator.enroll(target, id)?;
        if !authenticator.enrolled(target, id)? {
            return Err(invalid());
        }
    }
    // A virgin destination is unusable until all markers have been copied.
    target.put(&name, &secret)?;
    if target.get(&name)?.expose_secret() != secret.expose_secret() {
        return Err(invalid());
    }
    Ok(())
}

fn destination_matches_or_is_empty(
    backend: &dyn SecretBackend,
    name: &str,
    expected: &SecretString,
) -> Result<bool, AppError> {
    match backend.get(name) {
        Ok(previous) => Ok(previous.expose_secret() == expected.expose_secret()),
        Err(AppError::SecretMissing) => Ok(true),
        Err(error) => Err(error),
    }
}

/// Rewrap installation records under an exclusive epoch lease. The keystore
/// retains both keys until the caller has durably processed every record.
pub fn rotate_installation_key(
    backend: &dyn SecretBackend,
    installation: [u8; 16],
    generate: impl FnOnce(&mut [u8; 32]) -> Result<(), AppError>,
    rewrap: impl FnOnce(CaseHeadAuthenticator, CaseHeadAuthenticator) -> Result<(), AppError>,
) -> Result<(), AppError> {
    let name = root_name(installation);
    let secret = backend.get(&name)?;
    let (active, pending) = parse_keyring(secret.expose_secret())?;
    let next = if let Some(next) = pending {
        next
    } else {
        let epoch = active.epoch.checked_add(1).ok_or_else(invalid)?;
        let next = RootKey::generate(epoch, generate)?;
        let active = Zeroizing::new(active.encode());
        let next_encoded = Zeroizing::new(next.encode());
        let both = SecretString::from(format!("{};{}", active.as_str(), next_encoded.as_str()));
        backend.put(&name, &both)?;
        next
    };
    rewrap(
        CaseHeadAuthenticator::derive(installation, active.epoch, &active.root),
        CaseHeadAuthenticator::derive(installation, next.epoch, &next.root),
    )?;
    backend.put(&name, &SecretString::from(next.encode()))
}

fn root_name(installation: [u8; 16]) -> String {
    format!("CASE_HEAD_ROOT_V1_{}", hex::encode_upper(installation))
}

struct RootKey {
    epoch: u64,
    root: Zeroizing<[u8; 32]>,
}

impl RootKey {
    fn generate(
        epoch: u64,
        generate: impl FnOnce(&mut [u8; 32]) -> Result<(), AppError>,
    ) -> Result<Self, AppError> {
        let mut root = Zeroizing::new([0; 32]);
        generate(&mut root)?;
        Ok(Self { epoch, root })
    }

    fn decode(encoded: &str) -> Result<Self, AppError> {
        let (epoch, root) = encoded.split_once(':').ok_or_else(invalid)?;
        let value = epoch.parse::<u64>().map_err(|_| invalid())?;
        if value == 0 || value.to_string() != epoch {
            return Err(invalid());
        }
        let mut key = Zeroizing::new([0; 32]);
        hex::decode_to_slice(root.as_bytes(), key.as_mut()).map_err(|_| invalid())?;
        Ok(Self {
            epoch: value,
            root: key,
        })
    }

    fn encode(&self) -> String {
        let hex = Zeroizing::new(hex::encode(self.root.as_ref()));
        format!("{}:{}", self.epoch, hex.as_str())
    }
}

fn parse_keyring(value: &str) -> Result<(RootKey, Option<RootKey>), AppError> {
    if let Some((active, pending)) = value.split_once(';') {
        let active = RootKey::decode(active)?;
        let pending = RootKey::decode(pending)?;
        if active.epoch.checked_add(1) != Some(pending.epoch) {
            return Err(invalid());
        }
        Ok((active, Some(pending)))
    } else {
        Ok((RootKey::decode(value)?, None))
    }
}

fn invalid() -> AppError {
    AppError::Policy("case head witness requires reconciliation".into())
}

fn hmac_sha256(key: &[u8; 32], bytes: &[u8]) -> [u8; 32] {
    let mut ipad = Zeroizing::new([0x36; 64]);
    let mut opad = Zeroizing::new([0x5c; 64]);
    for ((i, o), key) in ipad.iter_mut().zip(opad.iter_mut()).zip(key) {
        *i ^= *key;
        *o ^= *key;
    }
    let mut inner = Sha256::new();
    inner.update(ipad.as_ref());
    inner.update(bytes);
    let digest: [u8; 32] = inner.finalize().into();
    let digest = Zeroizing::new(digest);
    let mut outer = Sha256::new();
    outer.update(opad.as_ref());
    outer.update(digest.as_ref());
    outer.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_record_promotes_only_a_matching_verified_head() -> Result<(), AppError> {
        let case = CaseId::parse("00000000-0000-4000-8000-000000000001").map_err(|_| invalid())?;
        let old = CaseHead {
            sequence: 4,
            hash: [5; 32],
        };
        let new = CaseHead {
            sequence: 8,
            hash: [6; 32],
        };
        let witness = CaseHeadAuthenticator::derive([7; 16], 1, &[9; 32]);
        let record = CaseHeadRecord::Pending {
            previous: Some(old),
            candidate: new,
        };
        let bytes = witness.authenticate(&case, record)?;
        assert_eq!(
            hex::encode(&bytes[bytes.len() - 32..]),
            "72d2dbb8e382256c839153618cf962ca4655ff8a5d6da5e5d9cf97894501dd75"
        );
        assert_eq!(witness.verify(&case, &bytes)?, record);
        assert_eq!(record.reconcile(new), HeadRecovery::Promote);
        assert_eq!(record.reconcile(old), HeadRecovery::Reconcile);
        assert_eq!(
            CaseHeadRecord::Committed(new).reconcile(old),
            HeadRecovery::Reconcile
        );
        assert_eq!(
            CaseHeadRecord::Committed(new).reconcile(new),
            HeadRecovery::Current
        );

        let other_case =
            CaseId::parse("00000000-0000-4000-8000-000000000002").map_err(|_| invalid())?;
        assert!(witness.verify(&other_case, &bytes).is_err());
        assert!(
            CaseHeadAuthenticator::derive([6; 16], 1, &[9; 32])
                .verify(&case, &bytes)
                .is_err()
        );
        assert!(
            CaseHeadAuthenticator::derive([7; 16], 2, &[9; 32])
                .verify(&case, &bytes)
                .is_err()
        );
        assert!(
            CaseHeadAuthenticator::derive([7; 16], 1, &[8; 32])
                .verify(&case, &bytes)
                .is_err()
        );
        for index in 0..bytes.len() {
            let mut altered = bytes.clone();
            altered[index] ^= 1;
            assert!(witness.verify(&case, &altered).is_err());
        }
        Ok(())
    }
}
