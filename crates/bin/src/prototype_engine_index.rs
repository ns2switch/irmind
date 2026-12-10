//! The experimental probe runs the actual case lifecycle without needing a private key.
use irmind_app::{CaseLifecycleStore, CaseLock, CryptoPorts, EnginePorts, Signer};
use irmind_domain::CaseId;
use std::{path::Path, sync::Arc};

struct VerificationOnly(Vec<u8>);

impl Signer for VerificationOnly {
    fn actor(&self) -> irmind_domain::Actor {
        irmind_domain::Actor::Analyst
    }

    fn public_key(&self) -> Vec<u8> {
        self.0.clone()
    }

    fn sign(&self, _: &[u8]) -> Result<Vec<u8>, irmind_app::AppError> {
        Err(irmind_app::AppError::Policy(
            "synthetic index probe is read only".into(),
        ))
    }
}

pub(super) fn run(
    args: &[std::ffi::OsString],
) -> irmind_verified_text_index_prototype::signed_probe::Result<()> {
    irmind_verified_text_index_prototype::signed_probe::measure_engine_session(args, open)
}

type Install = Box<dyn FnOnce(Arc<dyn CaseLifecycleStore>) -> Arc<dyn CaseLifecycleStore>>;

fn open(
    home: &Path,
    case: &CaseId,
    public_key: Vec<u8>,
    install: Install,
) -> irmind_verified_text_index_prototype::signed_probe::Result<(Box<dyn CaseLock>, [u8; 32])> {
    let storage = Arc::new(irmind_infra::LocalStore::open(home)?);
    let signer = Arc::new(VerificationOnly(public_key));
    let verifier = Arc::new(irmind_infra::LocalVerifier::from_signer(signer.as_ref()));
    let engine = irmind_app::Engine::new(
        EnginePorts::new(
            storage.clone(),
            storage.clone(),
            storage.clone(),
            storage.clone(),
            CryptoPorts::new(signer, verifier),
            Arc::new(irmind_security::MandatoryGuard::new()?),
        ),
        irmind_domain::ExecutionMode::Attended,
        Arc::new(irmind_infra::SystemClock),
    )?
    .with_case_lifecycle(install(storage));
    let lease = engine
        .open_case_session(case)?
        .ok_or(irmind_app::CaseLifecycleError::Unavailable)?;
    let workspace = engine.open_case_workspace(case, &irmind_app::CancellationToken::new())?;
    let head = workspace
        .audit
        .last()
        .ok_or(irmind_app::AppError::InvalidChain(0))?
        .hash;
    Ok((lease, head))
}
