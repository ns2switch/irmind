use irmind_app::{AppError, KeystoreManifest, SecretBackend};
use secrecy::SecretString;
use std::{collections::BTreeMap, sync::Mutex};

/// In-memory backend for tests that exercise installation-scoped secrets.
#[derive(Default)]
pub struct MemorySecrets(Mutex<BTreeMap<String, SecretString>>);

impl SecretBackend for MemorySecrets {
    fn manifest(&self) -> &'static KeystoreManifest {
        static MANIFEST: KeystoreManifest = KeystoreManifest {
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

    fn put(&self, name: &str, value: &SecretString) -> Result<(), AppError> {
        self.0
            .lock()
            .map_err(|_| AppError::SecretMissing)?
            .insert(name.to_owned(), value.clone());
        Ok(())
    }

    fn delete(&self, name: &str) -> Result<(), AppError> {
        self.0
            .lock()
            .map_err(|_| AppError::SecretMissing)?
            .remove(name)
            .ok_or(AppError::SecretMissing)?;
        Ok(())
    }
}
