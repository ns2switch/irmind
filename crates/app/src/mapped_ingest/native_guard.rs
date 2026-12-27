use crate::{AppError, ContentGuard, GuardRecordSchema, Screened};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

const CACHE_ENTRIES: usize = 8192;

/// A guard confined to a single ingestion's native key projections.
pub(crate) struct NativeGuard<'a> {
    guard: &'a dyn ContentGuard,
    identity: Option<String>,
    cached: Mutex<HashMap<[u8; 32], Arc<OnceLock<bool>>>>,
}

impl<'a> NativeGuard<'a> {
    pub(crate) fn new(guard: &'a dyn ContentGuard) -> Self {
        Self {
            guard,
            identity: guard.native_index_identity(),
            cached: Mutex::default(),
        }
    }
}

impl ContentGuard for NativeGuard<'_> {
    fn fingerprint(&self) -> String {
        self.guard.fingerprint()
    }

    fn native_index_identity(&self) -> Option<String> {
        self.identity.clone()
    }

    fn self_test(&self) -> Result<(), AppError> {
        self.guard.self_test()
    }

    fn screen(&self, input: &str) -> Result<Screened, AppError> {
        self.guard.screen(input)
    }

    fn native_index_key_visible(
        &self,
        schema: GuardRecordSchema,
        path: &str,
        key: &str,
        number: bool,
    ) -> bool {
        let mut digest = Sha256::new();
        digest.update([schema as u8, u8::from(number)]);
        digest.update(path.as_bytes());
        digest.update([0]);
        digest.update(key.as_bytes());
        let hash = digest.finalize().into();
        let entry = self.cached.lock().ok().and_then(|mut cache| {
            if let Some(entry) = cache.get(&hash) {
                return Some(Arc::clone(entry));
            }
            if cache.len() >= CACHE_ENTRIES {
                return None;
            }
            Some(Arc::clone(cache.entry(hash).or_default()))
        });
        let screen = || screen_key(self.guard, schema, path, key, number);
        entry.map_or_else(screen, |entry| *entry.get_or_init(screen))
    }
}

pub(crate) fn screen_key<G: ContentGuard + ?Sized>(
    guard: &G,
    schema: GuardRecordSchema,
    path: &str,
    key: &str,
    number: bool,
) -> bool {
    let mut value = if number {
        let Ok(value) = serde_json::from_str::<u64>(key) else {
            return false;
        };
        Value::from(value)
    } else {
        Value::from(key)
    };
    for part in path.rsplit('.') {
        value = if let Some(member) = part.strip_suffix("[0]") {
            json!({ (member): [value] })
        } else {
            json!({ (part): value })
        };
    }
    let input = value.to_string();
    guard
        .screen_evidence_record(&input, schema)
        .is_ok_and(|screened| screened.text == input && screened.detections.is_empty())
}
