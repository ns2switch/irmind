use super::{PendingSecretMigration, Selection, read_config, write_config};
use irmind_app::{
    AppError, CryptoPorts, Engine, EnginePorts, KeystoreManifest, SecretBackend, Signer,
    SignerBackend, hex, sha256,
};
use irmind_domain::{Actor, ExecutionMode};
use irmind_infra::{LocalStore, LocalVerifier, SystemClock};
use irmind_mod_keystore_file::FileKeystore;
use irmind_mod_keystore_os::OsKeystore;
use irmind_security::MandatoryGuard;
use secrecy::SecretString;
use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

struct InterruptedBackend {
    inner: Arc<dyn SecretBackend>,
    writes: AtomicUsize,
}

impl SecretBackend for InterruptedBackend {
    fn manifest(&self) -> &'static KeystoreManifest {
        self.inner.manifest()
    }

    fn get(&self, name: &str) -> Result<SecretString, AppError> {
        self.inner.get(name)
    }

    fn put(&self, name: &str, secret: &SecretString) -> Result<(), AppError> {
        if self.writes.fetch_add(1, Ordering::Relaxed) == 1 {
            return Err(AppError::Storage("synthetic transfer interruption".into()));
        }
        self.inner.put(name, secret)
    }

    fn delete(&self, name: &str) -> Result<(), AppError> {
        self.inner.delete(name)
    }
}

fn open_case_engine(
    home: &Path,
    secrets: Option<Arc<dyn SecretBackend>>,
    signer: Arc<dyn Signer>,
) -> Result<Engine<'static>, AppError> {
    let mut store = LocalStore::open(home)?;
    if let Some(secrets) = secrets {
        store.bind_case_head_witness(secrets)?;
    }
    let store = Arc::new(store);
    let verifier = Arc::new(LocalVerifier::from_signer(signer.as_ref()));
    Engine::new(
        EnginePorts::new(
            store.clone(),
            store.clone(),
            store.clone(),
            store,
            CryptoPorts::new(signer, verifier),
            Arc::new(MandatoryGuard::new()?),
        ),
        ExecutionMode::Attended,
        Arc::new(SystemClock),
    )
}

#[test]
#[ignore = "requires an isolated native credential store"]
fn selector_preserves_case_heads_after_interrupted_native_migration() -> anyhow::Result<()> {
    anyhow::ensure!(
        std::env::var_os("IRMIND_WITNESS_ISOLATED_KEYSTORE").is_some(),
        "requires an isolated native credential store"
    );
    let home = tempfile::tempdir()?;
    let file = Arc::new(FileKeystore::ephemeral(home.path())?);
    let os = Arc::new(OsKeystore::probe()?);
    let signer = file.create(Actor::Analyst)?;
    let fingerprint = hex(&sha256(&signer.public_key()));
    let initial = Selection {
        signer: "file".into(),
        secrets: "file".into(),
        analyst_key_fingerprint: Some(fingerprint.clone()),
    };
    write_config(home.path(), &initial)?;

    let legacy = open_case_engine(home.path(), None, signer.clone())?;
    let case = legacy.create_case("Synthetic case before the witness", "account 123456789012")?;
    drop(legacy);
    let engine = open_case_engine(home.path(), Some(file.clone()), signer.clone())?;
    engine.open_case_verified(&case.id, &irmind_app::CancellationToken::new())?;
    assert!(
        engine
            .case_head_notice(&case.id)
            .is_some_and(|notice| notice.contains("First local observation"))
    );
    let new_case =
        engine.create_case("Synthetic case after the witness", "account 123456789012")?;
    let to_os =
        || PendingSecretMigration::new(file.clone(), os.clone(), "file", fingerprint.clone());
    let active_session = LocalStore::open(home.path())?.keystore_selection_lease(false)?;
    let error = to_os().apply(home.path());
    assert!(error.is_err_and(|e| e.to_string().contains("Close other IRMind sessions")));
    assert!(read_config(home.path())? == Some(initial.clone()));
    drop(active_session);
    drop(engine);

    let interruption = Arc::new(InterruptedBackend {
        inner: os.clone(),
        writes: AtomicUsize::new(0),
    });
    let broken = PendingSecretMigration::new(
        file.clone(),
        interruption.clone(),
        "file",
        fingerprint.clone(),
    );
    let error = broken.apply(home.path());
    assert!(error.is_err_and(|e| {
        e.to_string()
            .contains("original secrets backend is still selected")
    }));
    assert_eq!(interruption.writes.load(Ordering::Relaxed), 2);
    assert!(read_config(home.path())? == Some(initial.clone()));
    let engine = open_case_engine(home.path(), Some(file.clone()), signer.clone())?;
    engine.verify(&case.id)?;
    engine.verify(&new_case.id)?;
    engine.change_scope(&case.id, "account 234567890123")?;
    drop(engine);

    to_os().apply(home.path())?;
    assert!(read_config(home.path())?.is_some_and(|selection| selection.secrets == "os"));
    let engine = open_case_engine(home.path(), Some(os.clone()), signer.clone())?;
    assert_eq!(engine.verify(&case.id)?, 2);
    engine.change_scope(&case.id, "account 345678901234")?;
    drop(engine);

    PendingSecretMigration::new(os, file.clone(), "file", fingerprint).apply(home.path())?;
    assert!(read_config(home.path())? == Some(initial));
    let engine = open_case_engine(home.path(), Some(file), signer)?;
    assert_eq!(engine.verify(&case.id)?, 3);
    assert_eq!(engine.case_head_notice(&case.id), None);
    engine.verify(&new_case.id)?;
    Ok(())
}
