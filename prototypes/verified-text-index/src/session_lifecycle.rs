//! Attach a rebuildable search cache to the ordinary engine case lease.
use irmind_app::{
    AppError, CancellationToken, CaseLifecycleStore, CaseLock, DeletionProgress,
    PreparedCaseDeletion, VerifiedCaseDeletion,
};
use irmind_domain::CaseId;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

pub type Head = [u8; 32];
type Warmup<R> = dyn Fn(&CaseId, Head, &CancellationToken) -> Option<R> + Send + Sync;

struct Generation<R> {
    head: Head,
    cancel: CancellationToken,
    ready: Option<Arc<R>>,
}

struct Slot<R> {
    current: Mutex<SlotState<R>>,
}

struct SlotState<R> {
    closed: bool,
    generation: Option<Generation<R>>,
}

struct RegistryEntry<R> {
    leases: usize,
    slot: Arc<Slot<R>>,
}

type Registry<R> = Arc<Mutex<HashMap<CaseId, RegistryEntry<R>>>>;

struct Lease<R> {
    id: CaseId,
    registry: Registry<R>,
    _underlying: Box<dyn CaseLock>,
}

impl<R> Drop for Lease<R> {
    fn drop(&mut self) {
        let mut registry = self
            .registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(entry) = registry.get_mut(&self.id) else {
            return;
        };
        entry.leases -= 1;
        if entry.leases == 0
            && let Some(entry) = registry.remove(&self.id)
        {
            let mut slot = entry
                .slot
                .current
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            slot.closed = true;
            if let Some(generation) = slot.generation.take() {
                generation.cancel.cancel();
            }
        }
    }
}

impl<R: Send + Sync> CaseLock for Lease<R> {}

/// The backend supplies a dedicated keystore-key-aware warmup. A missing key,
/// failed manifest check, or denied reservation returns no index and leaves the
/// authenticated Parquet path available.
pub struct IndexedCaseSessions<R> {
    storage: Arc<dyn CaseLifecycleStore>,
    slots: Registry<R>,
    warm: Arc<Warmup<R>>,
}

impl<R: Send + Sync + 'static> IndexedCaseSessions<R> {
    pub fn new(
        storage: Arc<dyn CaseLifecycleStore>,
        warm: impl Fn(&CaseId, Head, &CancellationToken) -> Option<R> + Send + Sync + 'static,
    ) -> Self {
        Self {
            storage,
            slots: Arc::new(Mutex::new(HashMap::new())),
            warm: Arc::new(warm),
        }
    }

    /// The caller obtains the current authenticated head through the usual
    /// custody path. A stale query can never use a previous index generation.
    pub fn ready(&self, id: &CaseId, head: Head) -> Option<Arc<R>> {
        let slot = self.active_slot(id)?;
        let current = slot.current.lock().ok()?;
        let active = current
            .generation
            .as_ref()
            .filter(|generation| generation.head == head)?;
        active.ready.clone()
    }

    fn active_slot(&self, id: &CaseId) -> Option<Arc<Slot<R>>> {
        Some(Arc::clone(&self.slots.lock().ok()?.get(id)?.slot))
    }

    fn warm_verified_head(&self, id: &CaseId, head: Head) {
        let Some(slot) = self.active_slot(id) else {
            return;
        };
        let Ok(mut current) = slot.current.lock() else {
            return;
        };
        if current.closed
            || current
                .generation
                .as_ref()
                .is_some_and(|generation| generation.head == head)
        {
            return;
        }
        if let Some(generation) = current.generation.take() {
            generation.cancel.cancel();
        }
        let cancel = CancellationToken::new();
        current.generation = Some(Generation {
            head,
            cancel: cancel.clone(),
            ready: None,
        });
        let slot = Arc::downgrade(&slot);
        let warm = Arc::clone(&self.warm);
        let id = id.clone();
        // Weak ownership lets closing the last engine session cancel warmup.
        let _spawn = std::thread::Builder::new()
            .name("irmind-text-index-warmup".into())
            .spawn(move || {
                if cancel.is_cancelled() {
                    return;
                }
                let Some(result) = warm(&id, head, &cancel) else {
                    return;
                };
                let Some(slot) = slot.upgrade() else { return };
                if let Ok(mut current) = slot.current.lock()
                    && !cancel.is_cancelled()
                    && !current.closed
                    && let Some(generation) = current
                        .generation
                        .as_mut()
                        .filter(|generation| generation.head == head)
                {
                    generation.ready = Some(Arc::new(result));
                }
            });
    }
}

impl<R: Send + Sync + 'static> CaseLifecycleStore for IndexedCaseSessions<R> {
    fn open_session(&self, id: &CaseId) -> Result<Box<dyn CaseLock>, AppError> {
        let underlying = self.storage.open_session(id)?;
        let Ok(mut slots) = self.slots.lock() else {
            return Ok(underlying);
        };
        let entry = slots.entry(id.clone()).or_insert_with(|| RegistryEntry {
            leases: 0,
            slot: Arc::new(Slot {
                current: Mutex::new(SlotState {
                    closed: false,
                    generation: None,
                }),
            }),
        });
        entry.leases += 1;
        Ok(Box::new(Lease {
            id: id.clone(),
            registry: Arc::clone(&self.slots),
            _underlying: underlying,
        }))
    }

    fn session_verified(&self, id: &CaseId, head: Head) {
        self.storage.session_verified(id, head);
        self.warm_verified_head(id, head);
    }

    fn prepare_deletion(
        &self,
        id: &CaseId,
        cancel: &CancellationToken,
    ) -> Result<Box<dyn PreparedCaseDeletion + '_>, AppError> {
        self.storage.prepare_deletion(id, cancel)
    }

    fn resume_deletion(
        &self,
        deletion: &VerifiedCaseDeletion,
        cancel: &CancellationToken,
    ) -> Result<DeletionProgress, AppError> {
        self.storage.resume_deletion(deletion, cancel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::mpsc,
        time::{Duration, Instant},
    };

    struct Storage;
    struct FileLease;
    impl CaseLock for FileLease {}

    impl CaseLifecycleStore for Storage {
        fn open_session(&self, _: &CaseId) -> Result<Box<dyn CaseLock>, AppError> {
            Ok(Box::new(FileLease))
        }
        fn prepare_deletion(
            &self,
            _: &CaseId,
            _: &CancellationToken,
        ) -> Result<Box<dyn PreparedCaseDeletion + '_>, AppError> {
            Err(irmind_app::CaseLifecycleError::Unavailable.into())
        }
        fn resume_deletion(
            &self,
            _: &VerifiedCaseDeletion,
            _: &CancellationToken,
        ) -> Result<DeletionProgress, AppError> {
            Err(irmind_app::CaseLifecycleError::Unavailable.into())
        }
    }

    fn fixture_case() -> CaseId {
        CaseId::parse("00000000-0000-4000-8000-000000000082").unwrap()
    }

    fn wait_ready(cache: &IndexedCaseSessions<Head>, id: &CaseId, head: Head) {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if cache.ready(id, head).as_deref() == Some(&head) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "verified head never became ready"
            );
            std::thread::yield_now();
        }
    }

    #[test]
    fn shared_case_leases_warm_once_and_invalidate_previous_heads() {
        let (started, calls) = mpsc::channel();
        let cache = IndexedCaseSessions::new(Arc::new(Storage), move |id, head, cancel| {
            started.send((id.clone(), head, cancel.clone())).unwrap();
            Some(head)
        });
        let id = fixture_case();
        let first = cache.open_session(&id).unwrap();
        let second = cache.open_session(&id).unwrap();
        let initial = [1; 32];
        cache.session_verified(&id, initial);
        cache.session_verified(&id, initial);
        let (started_id, head, previous) = calls.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!((started_id, head), (id.clone(), initial));
        wait_ready(&cache, &id, initial);
        assert!(calls.try_recv().is_err());
        drop(first);
        assert!(!previous.is_cancelled());
        let next = [2; 32];
        cache.session_verified(&id, next);
        let (_, head, current) = calls.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(head, next);
        assert!(previous.is_cancelled());
        assert!(cache.ready(&id, initial).is_none());
        wait_ready(&cache, &id, next);
        drop(second);
        assert!(current.is_cancelled());
        assert!(cache.ready(&id, next).is_none());
    }

    #[test]
    fn a_late_worker_cannot_repopulate_a_closed_session() {
        let (started, state) = mpsc::channel();
        let (unblock, worker) = mpsc::channel();
        let worker = Mutex::new(worker);
        let cache = IndexedCaseSessions::new(Arc::new(Storage), move |_, head, cancel| {
            started.send(cancel.clone()).unwrap();
            worker
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(2))
                .unwrap();
            Some(head)
        });
        let id = fixture_case();
        let lease = cache.open_session(&id).unwrap();
        let head = [3; 32];
        cache.session_verified(&id, head);
        let prior = state.recv_timeout(Duration::from_secs(2)).unwrap();
        drop(lease);
        assert!(prior.is_cancelled());
        let second = cache.open_session(&id).unwrap();
        assert!(cache.ready(&id, head).is_none());
        unblock.send(()).unwrap();
        drop(second);
    }
}
