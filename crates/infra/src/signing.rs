use crate::{
    Actor, AnalystApprovalVerifier, AppError, Signature, Signer, Verifier, VerifyingKey, storage,
    storage_reason,
};
#[cfg(test)]
use ed25519_dalek::{Signer as _, SigningKey};

thread_local! {
    // The strictly verified key objects are public. Keep at most one per
    // thread and compare its full encoding before reuse.
    static LAST_KEY: std::cell::Cell<Option<VerifyingKey>> = const { std::cell::Cell::new(None) };
}

pub(crate) fn verify_signature(
    public_key: &[u8],
    message: &[u8],
    sig: &[u8],
) -> Result<(), AppError> {
    let key: [u8; 32] = public_key
        .try_into()
        .map_err(|_| storage_reason("invalid public key size"))?;
    let signature: [u8; 64] = sig
        .try_into()
        .map_err(|_| storage_reason("invalid signature size"))?;
    let key = LAST_KEY.with(|cached| -> Result<_, AppError> {
        if let Some(decoded) = cached.get()
            && decoded.as_bytes() == &key
        {
            return Ok(decoded);
        }
        let decoded = VerifyingKey::from_bytes(&key).map_err(storage)?;
        cached.set(Some(decoded));
        Ok(decoded)
    })?;
    key.verify_strict(message, &Signature::from_bytes(&signature))
        .map_err(storage)
}
#[cfg(test)]
pub(crate) struct LocalSigner {
    pub(crate) key: SigningKey,
    pub(crate) actor: Actor,
}

#[cfg(test)]
impl Signer for LocalSigner {
    fn actor(&self) -> Actor {
        self.actor.clone()
    }
    fn public_key(&self) -> Vec<u8> {
        self.key.verifying_key().to_bytes().to_vec()
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, AppError> {
        Ok(self.key.sign(message).to_bytes().to_vec())
    }
}

#[derive(Clone)]
pub struct LocalVerifier {
    pub(crate) trusted: std::collections::BTreeMap<String, Vec<u8>>,
}

impl LocalVerifier {
    pub fn from_signer(signer: &dyn Signer) -> Self {
        Self {
            trusted: std::collections::BTreeMap::from([(
                signer.actor().as_storage(),
                signer.public_key(),
            )]),
        }
    }

    pub fn with_trusted_key(mut self, actor: &Actor, key: &[u8]) -> Result<Self, AppError> {
        if key.len() != 32 {
            return Err(AppError::Fixed(
                irmind_app::FixedAppError::AdapterSignature(
                    irmind_app::AdapterSignatureError::InvalidTrustedPublicKey,
                ),
            ));
        }
        if self
            .trusted
            .iter()
            .any(|(name, existing)| name != &actor.as_storage() && existing == key)
        {
            return Err(AppError::Fixed(
                irmind_app::FixedAppError::AdapterSignature(
                    irmind_app::AdapterSignatureError::ActorsShareAPublicKey,
                ),
            ));
        }
        if self
            .trusted
            .insert(actor.as_storage(), key.to_vec())
            .is_some_and(|existing| existing != key)
        {
            return Err(AppError::Fixed(
                irmind_app::FixedAppError::AdapterSignature(
                    irmind_app::AdapterSignatureError::TrustedActorKeyChanged,
                ),
            ));
        }
        Ok(self)
    }
}

impl Verifier for LocalVerifier {
    fn trusted_public_key(&self, actor: &Actor) -> Result<Vec<u8>, AppError> {
        self.trusted.get(&actor.as_storage()).cloned().ok_or({
            AppError::Fixed(irmind_app::FixedAppError::AdapterSignature(
                irmind_app::AdapterSignatureError::ActorPublicKeyIsNotTrusted,
            ))
        })
    }

    fn verify(&self, public_key: &[u8], message: &[u8], sig: &[u8]) -> Result<(), AppError> {
        verify_signature(public_key, message, sig)
    }
}

pub struct LocalAnalystVerifier(pub(crate) VerifyingKey);

impl AnalystApprovalVerifier for LocalAnalystVerifier {
    fn verify_analyst(&self, message: &[u8], signature: &[u8]) -> bool {
        let Ok(bytes): Result<[u8; 64], _> = signature.try_into() else {
            return false;
        };
        self.0
            .verify_strict(message, &Signature::from_bytes(&bytes))
            .is_ok()
    }
}

#[test]
fn strict_verification_rejects_malleable_and_weak_signatures() {
    let key = SigningKey::from_bytes(&[0x61; 32]);
    let public = key.verifying_key().to_bytes();
    let message = b"synthetic case";
    let signature = key.sign(message).to_bytes();
    assert!(verify_signature(&public, message, &signature).is_ok());

    // An alternate scalar S + L is the same group element but is noncanonical.
    let order: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut malleable = signature;
    let mut carry = 0;
    for (byte, order_byte) in malleable[32..].iter_mut().zip(order) {
        let sum = u16::from(*byte) + u16::from(order_byte) + carry;
        *byte = sum.to_le_bytes()[0];
        carry = sum >> 8;
    }
    assert!(verify_signature(&public, message, &malleable).is_err());

    let mut identity = [0; 32];
    identity[0] = 1;
    let mut noncanonical_identity = [0xff; 32];
    noncanonical_identity[0] = 0xee;
    noncanonical_identity[31] = 0x7f;
    let mut forged = [0; 64];
    forged[0] = 1;
    for weak in [identity, noncanonical_identity] {
        assert!(verify_signature(&weak, message, &forged).is_err());
        let mut weak_r = signature;
        weak_r[..32].copy_from_slice(&weak);
        assert!(verify_signature(&public, message, &weak_r).is_err());
    }
}
