#![forbid(unsafe_code)]
#![cfg(all(
    target_os = "linux",
    feature = "keystore-file",
    feature = "keystore-os"
))]

use irmind_app::{CryptoPorts, Engine, EnginePorts, SecretBackend, Signer, SignerBackend};
use irmind_domain::{Actor, ExecutionMode};
use irmind_infra::{LocalStore, LocalVerifier, SystemClock};
use irmind_mod_keystore_file::FileKeystore;
use irmind_mod_keystore_os::OsKeystore;
use irmind_security::MandatoryGuard;
use std::{path::Path, sync::Arc};

fn open_case_engine(
    home: &Path,
    secrets: Arc<dyn SecretBackend>,
    signer: Arc<dyn Signer>,
) -> Result<Engine<'static>, irmind_app::AppError> {
    let mut store = LocalStore::open(home)?;
    store.bind_case_head_witness(secrets)?;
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
#[ignore = "requires an isolated, unlocked Linux Secret Service"]
fn authenticated_case_head_survives_file_to_os_to_file() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::var_os("IRMIND_WITNESS_ISOLATED_SECRET_SERVICE").is_none() {
        return Err("run with an isolated Linux Secret Service".into());
    }
    let home = tempfile::tempdir()?;
    let vaults = tempfile::tempdir()?;
    let old = vaults.path().join("old");
    let new = vaults.path().join("new");
    std::fs::create_dir(&old)?;
    std::fs::create_dir(&new)?;
    let file = Arc::new(FileKeystore::ephemeral(&old)?);
    let signer = file.create(Actor::Analyst)?;
    let os = Arc::new(OsKeystore::probe()?);

    let engine = open_case_engine(home.path(), file.clone(), signer.clone())?;
    let case = engine.create_case(
        "Synthetic keystore witness transfer",
        "account 123456789012",
    )?;
    let maintenance = LocalStore::open(home.path())?;
    assert!(
        maintenance
            .copy_case_head_witness_secrets(file.as_ref(), os.as_ref())
            .is_err()
    );
    drop(engine);
    maintenance.copy_case_head_witness_secrets(file.as_ref(), os.as_ref())?;

    let engine = open_case_engine(home.path(), os.clone(), signer.clone())?;
    engine.verify(&case.id)?;
    engine.change_scope(&case.id, "account 098765432109")?;
    drop(engine);
    maintenance.rotate_case_head_witness(os.as_ref())?;
    let stale = open_case_engine(home.path(), file, signer.clone())?;
    assert!(stale.verify(&case.id).is_err());
    drop(stale);

    let destination = Arc::new(FileKeystore::ephemeral(&new)?);
    maintenance.copy_case_head_witness_secrets(os.as_ref(), destination.as_ref())?;
    let engine = open_case_engine(home.path(), destination, signer.clone())?;
    engine.verify(&case.id)?;
    assert_eq!(engine.case_head_notice(&case.id), None);
    drop(engine);

    // Removing only the external record cannot be mistaken for first observation
    // even after migration because enrollment followed the case in both transfers.
    std::fs::remove_file(
        home.path()
            .join("case-head-witness")
            .join(format!("{}.head", case.id.as_str())),
    )?;
    let engine = open_case_engine(home.path(), os, signer)?;
    assert!(engine.verify(&case.id).is_err());
    Ok(())
}
