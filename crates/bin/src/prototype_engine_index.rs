//! The experimental probe runs the actual case lifecycle without needing a private key.
use irmind_app::{CaseLifecycleStore, CaseLock, CryptoPorts, Engine, EnginePorts, Signer};
use irmind_domain::CaseId;
use irmind_verified_text_index_prototype::signed_probe::{self, Result as ProbeResult};
use std::{path::Path, sync::Arc, time::Instant};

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

pub(super) fn verify_audit(args: &[std::ffi::OsString], full: bool) -> ProbeResult<()> {
    let [home, case, fingerprint] = args else {
        return Err(std::io::Error::other("expected three synthetic audit arguments").into());
    };
    let id = case
        .to_str()
        .and_then(|value| CaseId::parse(value).ok())
        .ok_or(irmind_app::AppError::InvalidCaseId)?;
    let fingerprint = fingerprint
        .to_str()
        .ok_or_else(|| std::io::Error::other("invalid public fingerprint"))?;
    let home = Path::new(home);
    let started = Instant::now();
    let key = signed_probe::fixture_key_for_audit(home, &id, fingerprint)?;
    let (engine, _) = engine(home, key)?;
    if full {
        let workspace = engine.open_case_workspace(&id, &irmind_app::CancellationToken::new())?;
        println!(
            "signed_entries={} full_open_ms={:.3}",
            workspace.audit.len(),
            started.elapsed().as_secs_f64() * 1000.0
        );
        return Ok(());
    }
    let views = engine.inspect_streamed_case_views(&id, &irmind_app::CancellationToken::new())?;
    println!(
        "signed_entries={} approvals={} findings={} model_tokens={} audit_views_ms={:.3}",
        views.count,
        views.approvals.len(),
        views.findings.len(),
        views.budget.usage.model_tokens,
        started.elapsed().as_secs_f64() * 1000.0
    );
    Ok(())
}

type Install = Box<dyn FnOnce(Arc<dyn CaseLifecycleStore>) -> Arc<dyn CaseLifecycleStore>>;

fn open(
    home: &Path,
    case: &CaseId,
    public_key: Vec<u8>,
    install: Install,
) -> irmind_verified_text_index_prototype::signed_probe::Result<(Box<dyn CaseLock>, [u8; 32])> {
    let (engine, storage) = engine(home, public_key)?;
    let engine = engine.with_case_lifecycle(install(storage));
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

fn engine(
    home: &Path,
    public_key: Vec<u8>,
) -> ProbeResult<(Engine<'static>, Arc<irmind_infra::LocalStore>)> {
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
    )?;
    Ok((engine, storage))
}
