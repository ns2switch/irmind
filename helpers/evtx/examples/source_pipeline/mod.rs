//! Benchmarks use the same decoder catalog and bundled mappings as ingestion.
use ed25519_dalek::{Signer as _, SigningKey};
use irmind_app::{
    CryptoPorts, Engine, EnginePorts, Signer, SourceMapper,
    source_mapping::{MappingCatalog, SourceDecoderSelection},
};
use irmind_domain::{Actor, ExecutionMode};
use irmind_infra::{LocalStore, LocalVerifier, SystemClock};
use irmind_mod_mapping_evtx::{PowerShellMapping, SecurityMapping, SysmonMapping, SystemMapping};
use irmind_mod_parser_evtx::EvtxParser;
use irmind_security::MandatoryGuard;
use std::{path::Path, sync::Arc};

pub(super) fn store(
    root: &Path,
    parser: Arc<EvtxParser>,
) -> Result<LocalStore, Box<dyn std::error::Error>> {
    let mut mappings: Vec<Arc<dyn SourceMapper>> = Vec::new();
    for &id in SecurityMapping::EVENT_IDS {
        mappings.push(Arc::new(SecurityMapping::new(id)?));
    }
    mappings.push(Arc::new(SystemMapping::new()?));
    mappings.push(Arc::new(PowerShellMapping::new()?));
    mappings.push(Arc::new(SysmonMapping::new()?));
    let catalog = MappingCatalog::freeze(vec![parser], mappings)?;
    Ok(LocalStore::open_mapped(root, Arc::new(catalog))?)
}

pub(super) fn selection(parser: Arc<EvtxParser>) -> SourceDecoderSelection {
    SourceDecoderSelection::new(parser)
}

struct SyntheticSigner(SigningKey);
impl SyntheticSigner {
    fn new() -> Self {
        Self(SigningKey::from_bytes(&[19; 32]))
    }
}
impl Signer for SyntheticSigner {
    fn actor(&self) -> Actor {
        Actor::Analyst
    }
    fn public_key(&self) -> Vec<u8> {
        self.0.verifying_key().to_bytes().to_vec()
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, irmind_app::AppError> {
        Ok(self.0.sign(message).to_bytes().to_vec())
    }
}

pub(super) fn engine(
    local: &Arc<LocalStore>,
) -> Result<Engine<'static>, Box<dyn std::error::Error>> {
    let signer = Arc::new(SyntheticSigner::new());
    let verifier = Arc::new(LocalVerifier::from_signer(signer.as_ref()));
    Ok(Engine::new(
        EnginePorts::new(
            local.clone(),
            local.clone(),
            local.clone(),
            local.clone(),
            CryptoPorts::new(signer, verifier),
            Arc::new(MandatoryGuard::new()?),
        ),
        ExecutionMode::Attended,
        Arc::new(SystemClock),
    )?)
}
