//! Durable witness transitions. Callers hold the case operation lease.
use super::LocalStore;
use irmind_app::{
    AppError, SecretBackend, SignedEntry,
    case_head::{
        CaseHead, CaseHeadAuthenticator, CaseHeadObservation, CaseHeadRecord, HeadRecovery,
        rotate_installation_key,
    },
};
use irmind_domain::CaseId;
use rand::RngCore as _;
use rusqlite::Transaction;
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

#[cfg(test)]
mod journal;
#[cfg(test)]
pub(crate) mod metrics;

pub(crate) struct HeadWitness {
    storage: HeadWitnessDirectory,
    keystore: Arc<dyn SecretBackend>,
    enrolled_cases: Mutex<HashSet<CaseId>>,
    _epoch_lease: fs::File,
    #[cfg(test)]
    stop_after_commit: std::sync::atomic::AtomicBool,
}

impl LocalStore {
    /// Pin the selected keystore for the lifetime of a configured session.
    /// Backend handoff takes this lease exclusively before entering the
    /// witness epoch, so no startup can bind a stale selection.
    pub fn keystore_selection_lease(&self, exclusive: bool) -> Result<fs::File, AppError> {
        self.lease_file("keystore-selection.lock", !exclusive, false)
    }

    pub fn bind_case_head_witness(
        &mut self,
        keystore: Arc<dyn SecretBackend>,
    ) -> Result<(), AppError> {
        let home = self.witness_home()?;
        let root = home.join("case-head-witness");
        let installation = installation_identity(&home)?;
        let epoch_lease = self.lease_file("case-head-epoch.lock", true, true)?;
        let _init_lease = self.lease_file("case-head-init.lock", false, true)?;
        let empty = match fs::symlink_metadata(&root) {
            Ok(metadata) if metadata.is_dir() && !irmind_fs::is_source_link(&metadata) => {
                fs::read_dir(&root)
                    .map_err(|_| unavailable())?
                    .next()
                    .is_none()
            }
            Err(error) if error.kind() == ErrorKind::NotFound => true,
            Ok(_) | Err(_) => return Err(unavailable()),
        };
        self.head_witness = match CaseHeadAuthenticator::from_keystore(
            keystore.as_ref(),
            installation,
            empty.then_some(random_key),
        ) {
            Ok(authenticator) => Some(HeadWitness {
                storage: HeadWitnessDirectory::open(root, authenticator)?,
                keystore,
                enrolled_cases: Mutex::default(),
                _epoch_lease: epoch_lease,
                #[cfg(test)]
                stop_after_commit: std::sync::atomic::AtomicBool::new(false),
            }),
            Err(_) => None,
        };
        self.head_witness_configured = true;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn bind_case_head_witness_wal(
        &mut self,
        keystore: Arc<dyn SecretBackend>,
    ) -> Result<(), AppError> {
        self.bind_case_head_witness(keystore)?;
        let witness = self.head_witness.as_mut().ok_or_else(unavailable)?;
        witness.storage.journal = Some(journal::WitnessJournal::open(&witness.storage.root)?);
        Ok(())
    }

    /// Rotate using a store with no bound witness session. Existing reader and
    /// writer processes share the epoch lease and prevent rotation.
    pub fn rotate_case_head_witness(&self, keystore: &dyn SecretBackend) -> Result<(), AppError> {
        let _epoch = self.lease_file("case-head-epoch.lock", false, false)?;
        let _initialize = self.lease_file("case-head-init.lock", false, true)?;
        let home = self.witness_home()?;
        let root = home.join("case-head-witness");
        let installation = installation_identity(&home)?;
        if fs::symlink_metadata(&root)
            .map_err(|_| unavailable())?
            .is_dir()
        {
            irmind_fs::private_dir(&root).map_err(|_| unavailable())?;
        } else {
            return Err(unavailable());
        }
        rotate_installation_key(keystore, installation, random_key, |old, next| {
            let old = HeadWitnessDirectory {
                root: root.clone(),
                authenticator: old,
                #[cfg(test)]
                journal: None,
            };
            let next = HeadWitnessDirectory {
                root: root.clone(),
                authenticator: next,
                #[cfg(test)]
                journal: None,
            };
            let cases = old.file_ids()?;
            for id in cases.into_values() {
                let record = match next.read(&id) {
                    Ok(Some(record)) => record,
                    _ => old.read(&id)?.ok_or_else(reconciliation)?,
                };
                next.write(&id, record)?;
                next.authenticator.enroll(keystore, &id)?;
            }
            Ok(())
        })
    }

    /// Transfer witness credentials between unlocked keystores. The caller
    /// keeps the old backend selected until this succeeds and then restarts
    /// with the replacement. No active witness session may coexist.
    pub fn copy_case_head_witness_secrets(
        &self,
        source: &dyn SecretBackend,
        target: &dyn SecretBackend,
    ) -> Result<(), AppError> {
        let _epoch = self.lease_file("case-head-epoch.lock", false, false)?;
        let _initialize = self.lease_file("case-head-init.lock", false, true)?;
        let home = self.witness_home()?;
        let root = home.join("case-head-witness");
        let installation = installation_identity(&home)?;
        let authenticator = CaseHeadAuthenticator::from_keystore(
            source,
            installation,
            None::<fn(&mut [u8; 32]) -> Result<(), AppError>>,
        )?;
        let storage = HeadWitnessDirectory::open(root, authenticator)?;
        let mut ids = storage.file_ids()?;
        {
            let database = self.conn()?;
            let mut query = database
                .prepare(
                    "SELECT id FROM cases UNION SELECT case_id FROM case_deletion LIMIT 1000001",
                )
                .map_err(crate::storage)?;
            let rows = query
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(crate::storage)?;
            for row in rows {
                let id =
                    CaseId::parse(&row.map_err(crate::storage)?).map_err(|_| reconciliation())?;
                ids.insert(id.as_str().to_owned(), id);
                if ids.len() > 1_000_000 {
                    return Err(unavailable());
                }
            }
        }
        let mut enrolled = Vec::new();
        for id in ids.into_values() {
            let has_record = storage.read(&id)?.is_some();
            let source_enrolled = storage.authenticator.enrolled(source, &id)?;
            if source_enrolled != has_record {
                return Err(reconciliation());
            }
            if source_enrolled {
                enrolled.push(id);
            }
        }
        irmind_app::case_head::copy_installation_witness_secrets(
            source,
            target,
            installation,
            &enrolled,
        )
    }

    fn witness_home(&self) -> Result<PathBuf, AppError> {
        fs::canonicalize(self.lock_dir.parent().ok_or_else(unavailable)?).map_err(|_| unavailable())
    }

    pub(super) fn commit_case_entries(
        &self,
        tx: Transaction<'_>,
        first: &SignedEntry,
        last: &SignedEntry,
    ) -> Result<(), AppError> {
        let Some(witness) = &self.head_witness else {
            if self.head_witness_configured {
                return Err(unavailable());
            }
            return tx.commit().map_err(super::storage);
        };
        let id = CaseId::parse(&first.case_id).map_err(|_| reconciliation())?;
        let enrolled = witness.enrolled(&id)?;
        if first.seq > 1 && !enrolled {
            return Err(reconciliation());
        }
        let previous = (first.seq > 1).then(|| CaseHead {
            sequence: first.seq - 1,
            hash: first.prev,
        });
        let candidate = CaseHead::from(last);
        let successor = witness
            .storage
            .prepare_and_stage_successor(&id, previous, candidate)?;
        tx.commit().map_err(|_| AppError::CaseHeadCommitPending)?;
        #[cfg(test)]
        if witness
            .stop_after_commit
            .swap(false, std::sync::atomic::Ordering::Relaxed)
        {
            return Err(AppError::CaseHeadCommitPending);
        }
        witness
            .storage
            .promote_staged_successor(&id, candidate, successor)
            .map_err(|_| AppError::CaseHeadCommitPending)?;
        if !enrolled {
            witness
                .register(&id)
                .map_err(|_| AppError::CaseHeadCommitPending)?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn interrupt_case_head_after_commit(&self) -> Result<(), AppError> {
        self.require_available_case_head()?
            .ok_or_else(unavailable)?
            .stop_after_commit
            .store(true, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    pub(crate) fn require_available_case_head(&self) -> Result<Option<&HeadWitness>, AppError> {
        match (&self.head_witness, self.head_witness_configured) {
            (Some(witness), _) => Ok(Some(witness)),
            (None, false) => Ok(None),
            (None, true) => Err(unavailable()),
        }
    }

    pub(crate) fn prepare_case_head_deletion(
        &self,
        id: &CaseId,
        head: CaseHead,
        receipt_hash: [u8; 32],
    ) -> Result<(), AppError> {
        let Some(witness) = self.require_available_case_head()? else {
            return Ok(());
        };
        witness.require_current(id, head)?;
        witness
            .storage
            .write(id, CaseHeadRecord::DeletionPending { head, receipt_hash })
    }

    pub(crate) fn complete_case_head_deletion(
        &self,
        id: &CaseId,
        head: CaseHead,
        receipt_hash: [u8; 32],
        resume: bool,
    ) -> Result<(), AppError> {
        let Some(witness) = self.require_available_case_head()? else {
            return Ok(());
        };
        match witness.storage.read(id)? {
            Some(CaseHeadRecord::Deleted(previous)) if previous == head => Ok(()),
            Some(CaseHeadRecord::DeletionPending {
                head: pending,
                receipt_hash: expected,
            }) if pending == head && expected == receipt_hash => {
                witness.storage.write(id, CaseHeadRecord::Deleted(head))
            }
            None if resume && !witness.enrolled(id)? => {
                // Older deletions predate this state. The signed deletion
                // receipt is verified by the caller before this transition.
                witness.storage.write(id, CaseHeadRecord::Deleted(head))?;
                witness.register(id)
            }
            _ => Err(reconciliation()),
        }
    }

    pub(super) fn require_verified_write_base(
        &self,
        id: &CaseId,
        head: CaseHead,
    ) -> Result<(), AppError> {
        if let Some(witness) = self.require_available_case_head()? {
            witness.require_current(id, head)?;
        }
        Ok(())
    }

    pub(super) fn check_case_head_prefix(
        &self,
        id: &CaseId,
        head: CaseHead,
    ) -> Result<(), AppError> {
        let Some(witness) = &self.head_witness else {
            return Ok(());
        };
        match witness.storage.read(id)? {
            None if !witness.enrolled(id)? => Ok(()),
            Some(record) if record.reconcile(head) != HeadRecovery::Reconcile => Ok(()),
            _ => Err(reconciliation()),
        }
    }

    pub(super) fn observe_case_head(
        &self,
        id: &CaseId,
        head: CaseHead,
    ) -> Result<Option<CaseHeadObservation>, AppError> {
        match (&self.head_witness, self.head_witness_configured) {
            (Some(witness), _) => witness.observe(id, head).map(Some),
            (None, true) => Ok(Some(CaseHeadObservation::Unavailable)),
            (None, false) => Ok(None),
        }
    }
}

impl HeadWitness {
    fn enrolled(&self, id: &CaseId) -> Result<bool, AppError> {
        let mut enrolled = self.enrolled_cases.lock().map_err(|_| unavailable())?;
        if enrolled.contains(id) {
            return Ok(true);
        }
        let present = self
            .storage
            .authenticator
            .enrolled(self.keystore.as_ref(), id)?;
        if present {
            enrolled.insert(id.clone());
        }
        Ok(present)
    }

    fn require_current(&self, id: &CaseId, head: CaseHead) -> Result<(), AppError> {
        if self.enrolled(id)?
            && self
                .storage
                .read(id)?
                .is_some_and(|record| record.reconcile(head) == HeadRecovery::Current)
        {
            Ok(())
        } else {
            Err(reconciliation())
        }
    }

    fn register(&self, id: &CaseId) -> Result<(), AppError> {
        self.storage
            .authenticator
            .enroll(self.keystore.as_ref(), id)?;
        self.enrolled_cases
            .lock()
            .map_err(|_| unavailable())?
            .insert(id.clone());
        Ok(())
    }

    fn observe(&self, id: &CaseId, head: CaseHead) -> Result<CaseHeadObservation, AppError> {
        let enrolled = self.enrolled(id)?;
        let observed = self.storage.observe(id, head, enrolled)?;
        if !enrolled {
            self.register(id)?;
        }
        Ok(observed)
    }
}

fn installation_identity(home: &Path) -> Result<[u8; 16], AppError> {
    irmind_app::sha256(home.as_os_str().as_encoded_bytes())[..16]
        .try_into()
        .map_err(|_| unavailable())
}

fn random_key(bytes: &mut [u8; 32]) -> Result<(), AppError> {
    rand::rngs::OsRng
        .try_fill_bytes(bytes)
        .map_err(|_| unavailable())
}

struct HeadWitnessDirectory {
    root: PathBuf,
    authenticator: CaseHeadAuthenticator,
    #[cfg(test)]
    journal: Option<journal::WitnessJournal>,
}

impl HeadWitnessDirectory {
    fn open(root: PathBuf, authenticator: CaseHeadAuthenticator) -> Result<Self, AppError> {
        let created = match fs::create_dir(&root) {
            Ok(()) => true,
            Err(error) if error.kind() == ErrorKind::AlreadyExists => false,
            Err(_) => return Err(unavailable()),
        };
        if !fs::symlink_metadata(&root)
            .map_err(|_| unavailable())?
            .is_dir()
        {
            return Err(unavailable());
        }
        irmind_fs::private_dir(&root).map_err(|_| unavailable())?;
        if created {
            irmind_fs::sync_directory(root.parent().ok_or_else(unavailable)?)
                .map_err(|_| unavailable())?;
        }
        Ok(Self {
            root,
            authenticator,
            #[cfg(test)]
            journal: None,
        })
    }

    fn file_ids(&self) -> Result<BTreeMap<String, CaseId>, AppError> {
        let mut ids = BTreeMap::new();
        for entry in fs::read_dir(&self.root).map_err(|_| unavailable())? {
            let name = entry.map_err(|_| unavailable())?.file_name();
            let Some(stem) = name.to_str().and_then(|name| name.strip_suffix(".head")) else {
                continue;
            };
            let id = CaseId::parse(stem).map_err(|_| reconciliation())?;
            if name != witness_name(&id).as_str() || ids.len() == 1_000_000 {
                return Err(reconciliation());
            }
            ids.insert(stem.to_owned(), id);
        }
        Ok(ids)
    }

    /// The caller confirms enrollment independently of this directory.
    /// A valid existing record survives a crash before enrollment completes.
    fn observe(
        &self,
        id: &CaseId,
        verified: CaseHead,
        enrolled: bool,
    ) -> Result<CaseHeadObservation, AppError> {
        let Some(record) = self.read(id)? else {
            if enrolled {
                return Err(reconciliation());
            }
            self.write(id, CaseHeadRecord::Observed(verified))?;
            return Ok(CaseHeadObservation::First);
        };
        match record.reconcile(verified) {
            // A background verification may have created the first baseline
            // before the analyst opens the case. Keep its notice available
            // for that head until the next signed write advances it.
            HeadRecovery::Current if !enrolled || matches!(record, CaseHeadRecord::Observed(_)) => {
                Ok(CaseHeadObservation::First)
            }
            HeadRecovery::Current => Ok(CaseHeadObservation::Current),
            HeadRecovery::Promote => {
                self.write(id, CaseHeadRecord::Committed(verified))?;
                Ok(CaseHeadObservation::Recovered)
            }
            HeadRecovery::Reconcile => Err(reconciliation()),
        }
    }

    #[cfg(test)]
    fn prepare(
        &self,
        id: &CaseId,
        previous: Option<CaseHead>,
        candidate: CaseHead,
    ) -> Result<(), AppError> {
        self.check_append_base(id, previous, candidate)?;
        self.write(
            id,
            CaseHeadRecord::Pending {
                previous,
                candidate,
            },
        )
    }

    fn check_append_base(
        &self,
        id: &CaseId,
        previous: Option<CaseHead>,
        candidate: CaseHead,
    ) -> Result<(), AppError> {
        match (self.read(id)?, previous) {
            (None, None) if candidate.sequence == 1 => Ok(()),
            (Some(current), Some(old))
                if candidate.sequence > old.sequence
                    && current.reconcile(old) == HeadRecovery::Current =>
            {
                Ok(())
            }
            _ => Err(reconciliation()),
        }
    }

    fn prepare_and_stage_successor(
        &self,
        id: &CaseId,
        previous: Option<CaseHead>,
        candidate: CaseHead,
    ) -> Result<Option<tempfile::NamedTempFile>, AppError> {
        #[cfg(test)]
        let _time = metrics::measure(metrics::Phase::Intent);
        self.check_append_base(id, previous, candidate)?;
        let intent = CaseHeadRecord::Pending {
            previous,
            candidate,
        };
        #[cfg(test)]
        if self.journal.is_some() {
            self.write(id, intent)?;
            return Ok(None);
        }
        let pending = self.stage(id, intent)?;
        let successor = self.stage(id, CaseHeadRecord::Committed(candidate))?;
        // Synchronize both private temporary files early. Only the pending
        // record becomes the active witness before the SQLite commit.
        for file in [&pending, &successor] {
            #[cfg(test)]
            let _sync = metrics::measure(metrics::Phase::FileSync);
            file.as_file().sync_all().map_err(|_| unavailable())?;
        }
        self.install(id, pending)?;
        Ok(Some(successor))
    }

    fn promote_staged_successor(
        &self,
        id: &CaseId,
        candidate: CaseHead,
        successor: Option<tempfile::NamedTempFile>,
    ) -> Result<(), AppError> {
        #[cfg(test)]
        let _time = metrics::measure(metrics::Phase::Promote);
        if self
            .read(id)?
            .is_none_or(|record| record.reconcile(candidate) != HeadRecovery::Promote)
        {
            return Err(reconciliation());
        }
        #[cfg(test)]
        if self.journal.is_some() && successor.is_none() {
            return self.write(id, CaseHeadRecord::Committed(candidate));
        }
        let successor = successor.ok_or_else(reconciliation)?;
        let name = successor.path().file_name().ok_or_else(unavailable)?;
        let file = irmind_fs::open_regular_no_follow(&self.root, Path::new(name))
            .map_err(|_| unavailable())?;
        if irmind_fs::SourceFileSnapshot::capture(&file).map_err(|_| unavailable())?
            != irmind_fs::SourceFileSnapshot::capture(successor.as_file())
                .map_err(|_| unavailable())?
            || self.authenticate_file(id, file)? != CaseHeadRecord::Committed(candidate)
        {
            return Err(reconciliation());
        }
        self.install(id, successor)
    }

    fn read(&self, id: &CaseId) -> Result<Option<CaseHeadRecord>, AppError> {
        #[cfg(test)]
        if let Some(journal) = &self.journal {
            return journal
                .read(id)?
                .map(|record| self.authenticator.verify(id, &record))
                .transpose();
        }
        let name = witness_name(id);
        match fs::symlink_metadata(self.root.join(&name)) {
            Ok(metadata) if metadata.is_file() && !irmind_fs::is_source_link(&metadata) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Ok(_) | Err(_) => return Err(unavailable()),
        }
        let file = irmind_fs::open_regular_no_follow(&self.root, Path::new(&name))
            .map_err(|_| unavailable())?;
        self.authenticate_file(id, file).map(Some)
    }

    fn authenticate_file(&self, id: &CaseId, file: fs::File) -> Result<CaseHeadRecord, AppError> {
        if !irmind_fs::regular_file_has_single_link(&file).map_err(|_| unavailable())? {
            return Err(unavailable());
        }
        let mut bytes = Vec::new();
        file.take(257)
            .read_to_end(&mut bytes)
            .map_err(|_| unavailable())?;
        if bytes.len() > 256 {
            return Err(reconciliation());
        }
        self.authenticator.verify(id, &bytes)
    }

    fn write(&self, id: &CaseId, record: CaseHeadRecord) -> Result<(), AppError> {
        #[cfg(test)]
        if let Some(journal) = &self.journal {
            return journal.write(id, &self.authenticator.authenticate(id, record)?);
        }
        let temporary = self.stage(id, record)?;
        {
            #[cfg(test)]
            let _sync = metrics::measure(metrics::Phase::FileSync);
            temporary.as_file().sync_all().map_err(|_| unavailable())?;
        }
        self.install(id, temporary)
    }

    fn stage(
        &self,
        id: &CaseId,
        record: CaseHeadRecord,
    ) -> Result<tempfile::NamedTempFile, AppError> {
        let bytes = self.authenticator.authenticate(id, record)?;
        let mut temporary = tempfile::Builder::new()
            .prefix(".witness-")
            .tempfile_in(&self.root)
            .map_err(|_| unavailable())?;
        irmind_fs::private_file(temporary.path()).map_err(|_| unavailable())?;
        temporary.write_all(&bytes).map_err(|_| unavailable())?;
        Ok(temporary)
    }

    fn install(&self, id: &CaseId, temporary: tempfile::NamedTempFile) -> Result<(), AppError> {
        let destination = self.root.join(witness_name(id));
        let path = temporary.into_temp_path();
        irmind_fs::durable_replace(&path, &destination).map_err(|_| unavailable())?;
        #[cfg(test)]
        let _sync = metrics::measure(metrics::Phase::DirectorySync);
        irmind_fs::sync_directory(&self.root).map_err(|_| unavailable())
    }
}

fn witness_name(id: &CaseId) -> String {
    format!("{}.head", id.as_str())
}

fn reconciliation() -> AppError {
    AppError::Policy("case head witness requires reconciliation".into())
}

fn unavailable() -> AppError {
    AppError::Policy("case head witness storage unavailable".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open(root: &Path) -> Result<HeadWitnessDirectory, AppError> {
        HeadWitnessDirectory::open(
            root.to_owned(),
            CaseHeadAuthenticator::derive([1; 16], 1, &[2; 32]),
        )
    }

    #[test]
    fn recovery_between_durable_writes_requires_the_verified_candidate() -> Result<(), AppError> {
        let root = tempfile::tempdir().map_err(crate::storage)?;
        let case =
            CaseId::parse("44444444-4444-4444-4444-444444444444").map_err(|_| reconciliation())?;
        let previous = CaseHead {
            sequence: 14,
            hash: [3; 32],
        };
        let candidate = CaseHead {
            sequence: 38,
            hash: [4; 32],
        };
        let witnesses = open(root.path())?;
        assert!(witnesses.observe(&case, previous, true).is_err());
        assert_eq!(
            witnesses.observe(&case, previous, false)?,
            CaseHeadObservation::First
        );
        witnesses.prepare(&case, Some(previous), candidate)?;

        // Simulate process loss before the database commit or after it.
        drop(witnesses);
        let reopened = open(root.path())?;
        assert!(reopened.observe(&case, previous, true).is_err());
        assert!(reopened.prepare(&case, Some(previous), candidate).is_err());
        assert_eq!(
            reopened.observe(&case, candidate, true)?,
            CaseHeadObservation::Recovered
        );

        // A later restore of just the case leaves the new witness intact.
        drop(reopened);
        let reopened = open(root.path())?;
        assert!(reopened.observe(&case, previous, true).is_err());
        assert_eq!(
            reopened.observe(&case, candidate, true)?,
            CaseHeadObservation::Current
        );
        fs::remove_file(root.path().join(witness_name(&case))).map_err(crate::storage)?;
        assert!(reopened.observe(&case, candidate, true).is_err());
        Ok(())
    }

    #[test]
    fn sqlite_rollback_or_commit_is_observed_on_a_fresh_connection() -> Result<(), AppError> {
        use rusqlite::{Connection, params};

        for commit in [false, true] {
            let root = tempfile::tempdir().map_err(crate::storage)?;
            let id = CaseId::parse("44444444-4444-4444-4444-444444444444")
                .map_err(|_| reconciliation())?;
            let witness_root = root.path().join("witness");
            let database = root.path().join("test-audit.db");
            let mut journal = Connection::open(&database).map_err(crate::storage)?;
            journal
                .execute_batch(
                    "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
                 CREATE TABLE heads(seq INTEGER PRIMARY KEY, hash BLOB NOT NULL);",
                )
                .map_err(crate::storage)?;
            let old = CaseHead {
                sequence: 14,
                hash: [3; 32],
            };
            let candidate = CaseHead {
                sequence: 38,
                hash: [4; 32],
            };
            journal
                .execute(
                    "INSERT INTO heads VALUES (?1, ?2)",
                    params![old.sequence, old.hash.as_slice()],
                )
                .map_err(crate::storage)?;

            let witness = open(&witness_root)?;
            assert_eq!(
                witness.observe(&id, old, false)?,
                CaseHeadObservation::First
            );
            let transaction = journal.transaction().map_err(crate::storage)?;
            transaction
                .execute(
                    "INSERT INTO heads VALUES (?1, ?2)",
                    params![candidate.sequence, candidate.hash.as_slice()],
                )
                .map_err(crate::storage)?;
            witness.prepare(&id, Some(old), candidate)?;
            if commit {
                transaction.commit().map_err(crate::storage)?;
            } else {
                drop(transaction);
            }
            drop(witness);
            drop(journal);

            let journal = Connection::open(&database).map_err(crate::storage)?;
            let current = journal
                .query_row(
                    "SELECT seq, hash FROM heads ORDER BY seq DESC LIMIT 1",
                    [],
                    |row| {
                        Ok(CaseHead {
                            sequence: row.get(0)?,
                            hash: row.get(1)?,
                        })
                    },
                )
                .map_err(crate::storage)?;
            let witness = open(&witness_root)?;
            if commit {
                assert_eq!(current, candidate);
                assert_eq!(
                    witness.observe(&id, current, true)?,
                    CaseHeadObservation::Recovered
                );
                assert_eq!(
                    witness.observe(&id, current, true)?,
                    CaseHeadObservation::Current
                );
            } else {
                assert_eq!(current, old);
                assert!(witness.observe(&id, current, true).is_err());
                assert!(witness.prepare(&id, Some(old), candidate).is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn different_installations_and_rotated_keys_cannot_claim_old_witnesses() -> Result<(), AppError>
    {
        let root = tempfile::tempdir().map_err(crate::storage)?;
        let case =
            CaseId::parse("44444444-4444-4444-4444-444444444444").map_err(|_| reconciliation())?;
        let verified = CaseHead {
            sequence: 38,
            hash: [4; 32],
        };
        let old = open(root.path())?;
        old.observe(&case, verified, false)?;
        let other_installation = HeadWitnessDirectory::open(
            root.path().to_owned(),
            CaseHeadAuthenticator::derive([3; 16], 1, &[2; 32]),
        )?;
        let rotated = HeadWitnessDirectory::open(
            root.path().to_owned(),
            CaseHeadAuthenticator::derive([1; 16], 2, &[5; 32]),
        )?;
        assert!(other_installation.observe(&case, verified, false).is_err());
        assert!(rotated.observe(&case, verified, true).is_err());

        // Test a verified reauthentication, under an exclusive lease in production.
        let record = old.read(&case)?.ok_or_else(reconciliation)?;
        assert_eq!(record.reconcile(verified), HeadRecovery::Current);
        rotated.write(&case, record)?;
        assert!(old.read(&case).is_err());
        assert_eq!(
            rotated.observe(&case, verified, true)?,
            CaseHeadObservation::First
        );
        Ok(())
    }

    #[test]
    fn rotation_resumes_after_rewrapping_a_file_before_its_enrollment() -> Result<(), AppError> {
        let home = tempfile::tempdir().map_err(crate::storage)?;
        let keystore = Arc::new(irmind_testkit::MemorySecrets::default());
        let mut store = LocalStore::open(home.path())?;
        store.bind_case_head_witness(keystore.clone())?;
        let engine = test_engine(Arc::new(store), false)?;
        let first = engine.create_case("Synthetic witness rotation alpha", "local scope")?;
        let second = engine.create_case("Synthetic witness rotation beta", "local scope")?;
        let maintenance = LocalStore::open(home.path())?;
        assert!(matches!(
            maintenance.rotate_case_head_witness(keystore.as_ref()),
            Err(AppError::CaseLifecycle(
                irmind_app::CaseLifecycleError::Busy
            ))
        ));
        drop(engine);

        let canonical_home = fs::canonicalize(home.path()).map_err(crate::storage)?;
        let root = canonical_home.join("case-head-witness");
        let installation = installation_identity(&canonical_home)?;
        let interrupted =
            rotate_installation_key(keystore.as_ref(), installation, random_key, |old, next| {
                let old = HeadWitnessDirectory {
                    root: root.clone(),
                    authenticator: old,
                    journal: None,
                };
                let record = old.read(&first.id)?.ok_or_else(reconciliation)?;
                let updated = HeadWitnessDirectory {
                    root,
                    authenticator: next,
                    journal: None,
                };
                updated.write(&first.id, record)?;
                Err(AppError::Cancelled)
            });
        assert!(matches!(interrupted, Err(AppError::Cancelled)));

        let mut blocked = LocalStore::open(home.path())?;
        blocked.bind_case_head_witness(keystore.clone())?;
        let engine = test_engine(Arc::new(blocked), false)?;
        assert_eq!(engine.verify(&first.id)?, 1);
        assert!(
            engine
                .change_scope(&second.id, "different synthetic scope")
                .is_err()
        );
        drop(engine);
        maintenance.rotate_case_head_witness(keystore.as_ref())?;

        let mut rotated = LocalStore::open(home.path())?;
        rotated.bind_case_head_witness(keystore)?;
        let engine = test_engine(Arc::new(rotated), false)?;
        for id in [&first.id, &second.id] {
            assert_eq!(engine.verify(id)?, 1);
            engine.change_scope(id, "different synthetic scope")?;
            assert_eq!(engine.verify(id)?, 2);
        }
        Ok(())
    }

    #[test]
    #[ignore = "local durable write cost measurement"]
    fn measure_witness_syncs_for_group_ingest_and_approval_writes() -> Result<(), AppError> {
        use std::{io::Write, time::Instant};

        let root = tempfile::tempdir().map_err(crate::storage)?;
        let id =
            CaseId::parse("44444444-4444-4444-4444-444444444444").map_err(|_| reconciliation())?;
        for (scenario, writes, stride) in [("80k grouped", 625, 128), ("approvals", 1_000, 1)] {
            let mut measurements = Vec::new();
            for attempt in 0..3 {
                let witnesses = open(&root.path().join(format!("{stride}-{attempt}")))?;
                let mut old = CaseHead {
                    sequence: 1,
                    hash: [0; 32],
                };
                witnesses.observe(&id, old, false)?;
                let start = Instant::now();
                for index in 1..=writes {
                    let mut hash = [0; 32];
                    write!(hash.as_mut_slice(), "{index}").map_err(crate::storage)?;
                    let candidate = CaseHead {
                        sequence: old.sequence + stride,
                        hash,
                    };
                    witnesses.prepare(&id, Some(old), candidate)?;
                    assert_eq!(
                        witnesses.observe(&id, candidate, true)?,
                        CaseHeadObservation::Recovered
                    );
                    old = candidate;
                }
                measurements.push(start.elapsed());
            }
            measurements.sort_unstable();
            eprintln!(
                "{scenario}: {writes} intent/promotion pairs, median {:?}, range {:?}–{:?}",
                measurements[1], measurements[0], measurements[2]
            );
        }
        Ok(())
    }

    #[test]
    fn full_first_open_enrolls_and_cold_open_rejects_a_valid_prefix() -> Result<(), AppError> {
        full_first_open_enrolls_and_cold_open_rejects_a_valid_prefix_with_transport(false)?;
        full_first_open_enrolls_and_cold_open_rejects_a_valid_prefix_with_transport(true)
    }

    fn full_first_open_enrolls_and_cold_open_rejects_a_valid_prefix_with_transport(
        wal: bool,
    ) -> Result<(), AppError> {
        let home = tempfile::tempdir().map_err(crate::storage)?;
        let legacy = Arc::new(LocalStore::open(home.path())?);
        let engine = test_engine(legacy, false)?;
        let case = engine.create_case("Synthetic witness adoption", "local scope")?;
        drop(engine);

        let keystore = Arc::new(irmind_testkit::MemorySecrets::default());
        let mut store = LocalStore::open(home.path())?;
        bind_transport(&mut store, keystore.clone(), wal)?;
        let store = Arc::new(store);
        let engine = test_engine(store.clone(), false)?;
        // The case list can verify the case first. Opening it in a later
        // session must still surface the observation and its age limit.
        assert_eq!(engine.verify(&case.id)?, 1);
        drop(engine);
        drop(store);
        let mut store = LocalStore::open(home.path())?;
        bind_transport(&mut store, keystore.clone(), wal)?;
        let store = Arc::new(store);
        let engine = test_engine(store.clone(), false)?;
        engine.open_case_verified(&case.id, &irmind_app::CancellationToken::new())?;
        assert!(
            engine
                .case_head_notice(&case.id)
                .is_some_and(|s| s.contains("First local observation"))
        );
        let baseline = store
            .require_available_case_head()?
            .ok_or_else(unavailable)?
            .storage
            .read(&case.id)?
            .ok_or_else(reconciliation)?;
        engine.change_scope(&case.id, "local evidence only")?;
        let head =
            crate::AuditLog::last_entry(store.as_ref(), &case.id)?.ok_or_else(reconciliation)?;
        let witnesses = store
            .require_available_case_head()?
            .ok_or_else(unavailable)?;
        assert_eq!(
            witnesses.storage.read(&case.id)?,
            Some(CaseHeadRecord::Committed(CaseHead::from(&head))),
        );

        // Restore a complete, internally valid older case state, without
        // restoring the installation witness or its keystore markers.
        store
            .conn()?
            .execute_batch(
                "DROP TRIGGER audit_no_delete;
             DELETE FROM audit WHERE seq > 1;
             UPDATE cases SET scope = 'local scope';",
            )
            .map_err(crate::storage)?;
        drop(engine);
        drop(store);
        let mut reopened = LocalStore::open(home.path())?;
        bind_transport(&mut reopened, keystore.clone(), wal)?;
        let store = Arc::new(reopened);
        let engine = test_engine(store.clone(), false)?;
        let result = engine.open_case_verified(&case.id, &irmind_app::CancellationToken::new());
        assert!(
            matches!(result, Err(error) if error.to_string().contains("requires reconciliation"))
        );

        // Restoring both independently valid older copies is outside the
        // witness's freshness guarantee.
        store
            .require_available_case_head()?
            .ok_or_else(unavailable)?
            .storage
            .write(&case.id, baseline)?;
        drop(engine);
        drop(store);
        let mut reopened = LocalStore::open(home.path())?;
        bind_transport(&mut reopened, keystore, wal)?;
        let engine = test_engine(Arc::new(reopened), false)?;
        assert_eq!(engine.verify(&case.id)?, 1);
        Ok(())
    }

    #[test]
    fn missing_keystore_keeps_verification_readable_and_refuses_a_write() -> Result<(), AppError> {
        let home = tempfile::tempdir().map_err(crate::storage)?;
        let secrets = Arc::new(irmind_testkit::MemorySecrets::default());
        let mut store = LocalStore::open(home.path())?;
        store.bind_case_head_witness(secrets)?;
        let engine = test_engine(Arc::new(store), false)?;
        let case = engine.create_case("Synthetic witness unavailable", "local scope")?;
        drop(engine);

        let mut missing = LocalStore::open(home.path())?;
        missing.bind_case_head_witness(Arc::new(irmind_testkit::MemorySecrets::default()))?;
        let engine = test_engine(Arc::new(missing), false)?;
        assert_eq!(engine.verify(&case.id)?, 1);
        assert!(
            engine
                .case_head_notice(&case.id)
                .is_some_and(|s| s.contains("unavailable"))
        );
        assert!(
            engine
                .change_scope(&case.id, "local evidence only")
                .is_err()
        );
        assert_eq!(engine.verify(&case.id)?, 1);
        Ok(())
    }

    #[test]
    fn concurrent_sessions_preserve_one_chain() -> Result<(), AppError> {
        concurrent_sessions_preserve_one_chain_with_transport(false)?;
        concurrent_sessions_preserve_one_chain_with_transport(true)
    }

    fn concurrent_sessions_preserve_one_chain_with_transport(wal: bool) -> Result<(), AppError> {
        let home = tempfile::tempdir().map_err(crate::storage)?;
        let keystore = Arc::new(irmind_testkit::MemorySecrets::default());
        let mut first = LocalStore::open(home.path())?;
        bind_transport(&mut first, keystore.clone(), wal)?;
        let first = Arc::new(first);
        let mut second = LocalStore::open(home.path())?;
        bind_transport(&mut second, keystore, wal)?;
        let first_engine = test_engine(first.clone(), true)?;
        let second_engine = test_engine(Arc::new(second), true)?;
        let case = first_engine.create_case("Synthetic witness concurrency", "local scope")?;
        std::thread::scope(|scope| {
            let id = &case.id;
            let a = scope.spawn(|| first_engine.change_scope(id, "synthetic alpha"));
            let b = scope.spawn(|| second_engine.change_scope(id, "synthetic beta"));
            a.join().map_err(|_| reconciliation())??;
            b.join().map_err(|_| reconciliation())??;
            Ok::<_, AppError>(())
        })?;
        assert_eq!(first_engine.verify(&case.id)?, 3);
        assert_eq!(second_engine.verify(&case.id)?, 3);
        Ok(())
    }

    #[test]
    fn signed_deletion_leaves_an_authenticated_tombstone() -> Result<(), AppError> {
        let home = tempfile::tempdir().map_err(crate::storage)?;
        let keystore = Arc::new(irmind_testkit::MemorySecrets::default());
        let mut store = LocalStore::open(home.path())?;
        store.bind_case_head_witness(keystore)?;
        let store = Arc::new(store);
        let engine = test_engine(store.clone(), true)?;
        let case = engine.create_case("Synthetic witness deletion", "local scope")?;
        let session = engine.open_case_session(&case.id)?;
        assert!(matches!(
            engine.prepare_case_deletion(&case.id, &irmind_app::CancellationToken::new()),
            Err(AppError::CaseLifecycle(
                irmind_app::CaseLifecycleError::Busy
            ))
        ));
        drop(session);
        let last =
            crate::AuditLog::last_entry(store.as_ref(), &case.id)?.ok_or_else(reconciliation)?;
        let prepared =
            engine.prepare_case_deletion(&case.id, &irmind_app::CancellationToken::new())?;
        let result = engine.delete_prepared_case(
            prepared,
            case.id.as_str(),
            Some("synthetic custody test".into()),
        )?;
        assert!(result.complete);
        let witnesses = store
            .require_available_case_head()?
            .ok_or_else(unavailable)?;
        assert_eq!(
            witnesses.storage.read(&case.id)?,
            Some(CaseHeadRecord::Deleted(CaseHead::from(&last)))
        );
        assert!(engine.verify(&case.id).is_err());
        Ok(())
    }

    fn test_engine(
        store: Arc<LocalStore>,
        lifecycle: bool,
    ) -> Result<irmind_app::Engine<'static>, AppError> {
        let signer = Arc::new(crate::LocalSigner {
            key: ed25519_dalek::SigningKey::from_bytes(&[62; 32]),
            actor: irmind_domain::Actor::Analyst,
        });
        let engine = irmind_app::Engine::new(
            irmind_app::EnginePorts::new(
                store.clone(),
                store.clone(),
                store.clone(),
                store.clone(),
                irmind_app::CryptoPorts::new(
                    signer.clone(),
                    Arc::new(crate::LocalVerifier::from_signer(signer.as_ref())),
                ),
                Arc::new(irmind_security::MandatoryGuard::new()?),
            ),
            irmind_domain::ExecutionMode::Attended,
            Arc::new(crate::SystemClock),
        )?;
        Ok(if lifecycle {
            engine.with_case_lifecycle(store)
        } else {
            engine
        })
    }

    #[test]
    fn interrupted_promotion_recovers_signed_ingestion_and_report_proofs() -> Result<(), AppError> {
        interrupted_promotion_recovers_signed_ingestion_and_report_proofs_with_transport(false)?;
        interrupted_promotion_recovers_signed_ingestion_and_report_proofs_with_transport(true)
    }

    fn interrupted_promotion_recovers_signed_ingestion_and_report_proofs_with_transport(
        wal: bool,
    ) -> Result<(), AppError> {
        use irmind_app::{
            CancellationToken, LargeCaseUseCases, ReportDocumentFormat, ReportDocumentLanguage,
            ReportPublicationPlan,
            source_mapping::MappingCatalog,
            v10_proofs::{CaseCheckpointV1, ReportCitationsV1},
        };

        let home = tempfile::tempdir().map_err(crate::storage)?;
        let source = tempfile::tempdir().map_err(crate::storage)?;
        fs::write(
            source.path().join("event.json"),
            br#"{"eventTime":"2026-01-01T12:00:00Z","eventName":"SyntheticEvent"}"#,
        )
        .map_err(crate::storage)?;
        let catalog = Arc::new(MappingCatalog::freeze(
            vec![Arc::new(irmind_mod_parser_json::JsonSourceDecoder)],
            vec![Arc::new(
                irmind_mod_mapping_json_compat::JsonCompatibilityMapping::new()?,
            )],
        )?);
        let parser = Arc::new(catalog.decoder_selection("parser-json", "json-source-v1")?);
        let key = Arc::new(irmind_testkit::MemorySecrets::default());
        let open = || {
            let mut store = LocalStore::open_mapped(home.path(), catalog.clone())?;
            bind_transport(&mut store, key.clone(), wal)?;
            let store = Arc::new(store);
            let engine = test_engine(store.clone(), false)?
                .with_large_case_pipeline(store.clone(), parser.clone());
            Ok::<_, AppError>((store, engine))
        };
        let (store, engine) = open()?;
        let case = engine.create_case("Synthetic interrupted publication", "local")?;
        store.interrupt_case_head_after_commit()?;
        let cancel = CancellationToken::new();
        let ingest = LargeCaseUseCases {
            engine: &engine,
            store: store.as_ref(),
            parser: parser.as_ref(),
        };
        assert!(matches!(
            ingest.ingest_local(&case.id, source.path(), "event.json", true, &cancel),
            Err(AppError::CaseHeadCommitPending)
        ));
        drop(engine);
        drop(store);

        let (store, engine) = open()?;
        let count = engine.verify(&case.id)?;
        assert!(count > 1);
        assert_recovered(&engine, &case.id);
        store.interrupt_case_head_after_commit()?;
        let report = engine.plan_and_publish_cited_report(&case.id, &cancel, |entries, _| {
            let head = entries.last().ok_or_else(reconciliation)?;
            Ok(ReportPublicationPlan {
                checkpoint: CaseCheckpointV1 {
                    case_id: case.id.clone(),
                    sequence: head.seq,
                    entry_hash: head.hash,
                },
                citations: ReportCitationsV1(vec![]),
                analyst: None,
                language: ReportDocumentLanguage::English,
                format: ReportDocumentFormat::Markdown,
            })
        });
        assert!(matches!(report, Err(AppError::CaseHeadCommitPending)));
        drop(engine);
        drop(store);

        let (_, engine) = open()?;
        assert_eq!(engine.verify(&case.id)?, count + 1);
        assert_recovered(&engine, &case.id);
        Ok(())
    }

    fn assert_recovered(engine: &irmind_app::Engine<'_>, id: &CaseId) {
        assert!(
            engine
                .case_head_notice(id)
                .is_some_and(|notice| notice.contains("matches the interrupted write"))
        );
    }

    fn bind_transport(
        store: &mut LocalStore,
        keystore: Arc<dyn SecretBackend>,
        wal: bool,
    ) -> Result<(), AppError> {
        if wal {
            store.bind_case_head_witness_wal(keystore)
        } else {
            store.bind_case_head_witness(keystore)
        }
    }

    #[test]
    fn wal_key_rotation_resumes_after_rewrapping_before_enrollment() -> Result<(), AppError> {
        let home = tempfile::tempdir().map_err(crate::storage)?;
        let keystore = Arc::new(irmind_testkit::MemorySecrets::default());
        let mut store = LocalStore::open(home.path())?;
        store.bind_case_head_witness_wal(keystore.clone())?;
        let root = store
            .require_available_case_head()?
            .ok_or_else(unavailable)?
            .storage
            .root
            .clone();
        let installation = installation_identity(&store.witness_home()?)?;
        let engine = test_engine(Arc::new(store), false)?;
        let first = engine.create_case("Synthetic WAL rotation one", "local scope")?;
        let second = engine.create_case("Synthetic WAL rotation two", "local scope")?;
        let rotate = || {
            rotate_installation_key(keystore.as_ref(), installation, random_key, |old, next| {
                let open = |authenticator| {
                    Ok::<_, AppError>(HeadWitnessDirectory {
                        root: root.clone(),
                        authenticator,
                        journal: Some(journal::WitnessJournal::open(&root)?),
                    })
                };
                let old = open(old)?;
                let next = open(next)?;
                let ids = old.journal.as_ref().ok_or_else(unavailable)?.ids()?;
                assert_eq!(ids.len(), 2);
                for id in ids {
                    if let Ok(Some(record)) = next.read(&id) {
                        next.write(&id, record)?;
                        next.authenticator.enroll(keystore.as_ref(), &id)?;
                    } else {
                        let record = old.read(&id)?.ok_or_else(reconciliation)?;
                        next.write(&id, record)?;
                        // Simulate exit after the WAL rewrap and before updating enrollment.
                        return Err(AppError::Cancelled);
                    }
                }
                Ok(())
            })
        };
        let exclusive = LocalStore::open(home.path())?;
        assert!(
            exclusive
                .lease_file("case-head-epoch.lock", false, false)
                .is_err()
        );
        drop(engine);
        let lease = exclusive.lease_file("case-head-epoch.lock", false, false)?;
        assert!(matches!(rotate(), Err(AppError::Cancelled)));
        assert!(matches!(rotate(), Err(AppError::Cancelled)));
        rotate()?;
        drop(lease);
        let mut reopened = LocalStore::open(home.path())?;
        reopened.bind_case_head_witness_wal(keystore)?;
        let engine = test_engine(Arc::new(reopened), false)?;
        assert_eq!(engine.verify(&first.id)?, 1);
        assert_eq!(engine.verify(&second.id)?, 1);
        Ok(())
    }

    #[test]
    fn wal_survives_abrupt_exit_between_the_durable_barriers() -> Result<(), AppError> {
        use rusqlite::Connection;
        let id =
            CaseId::parse("44444444-4444-4444-4444-444444444444").map_err(|_| reconciliation())?;
        let old = CaseHead {
            sequence: 14,
            hash: [3; 32],
        };
        let next = CaseHead {
            sequence: 38,
            hash: [4; 32],
        };
        for cut in ["intent", "case", "promotion"] {
            let home = tempfile::tempdir().map_err(crate::storage)?;
            // Darwin can return a temporary path under a symlinked /var.
            // Keep SQLite NOFOLLOW and use the physical directory throughout.
            let root = fs::canonicalize(home.path()).map_err(crate::storage)?;
            let database = Connection::open(root.join("case.sqlite3")).map_err(crate::storage)?;
            database
                .execute_batch(
                    "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
                 CREATE TABLE head AS SELECT 14 AS sequence;",
                )
                .map_err(crate::storage)?;
            drop(database);
            let mut witness = open(&root)?;
            witness.journal = Some(journal::WitnessJournal::open(&root)?);
            assert_eq!(
                witness.observe(&id, old, false)?,
                CaseHeadObservation::First
            );
            drop(witness);
            let child =
                std::process::Command::new(std::env::current_exe().map_err(crate::storage)?)
                    .args(["--exact", "sqlite::head_witness::tests::wal_cut_child"])
                    .env("IRMIND_TEST_WITNESS_CUT_HOME", &root)
                    .env("IRMIND_TEST_WITNESS_CUT_POINT", cut)
                    .output()
                    .map_err(crate::storage)?;
            assert_eq!(child.status.code(), Some(77));
            let database = Connection::open(root.join("case.sqlite3")).map_err(crate::storage)?;
            let sequence = database
                .query_row("SELECT sequence FROM head", [], |row| row.get::<_, u64>(0))
                .map_err(crate::storage)?;
            let mut witness = open(&root)?;
            witness.journal = Some(journal::WitnessJournal::open(&root)?);
            if cut == "intent" {
                assert_eq!(sequence, old.sequence);
                assert!(witness.observe(&id, old, true).is_err());
            } else {
                assert_eq!(sequence, next.sequence);
                let expected = if cut == "case" {
                    CaseHeadObservation::Recovered
                } else {
                    CaseHeadObservation::Current
                };
                assert_eq!(witness.observe(&id, next, true)?, expected);
                assert!(witness.observe(&id, old, true).is_err());
            }
        }
        Ok(())
    }

    #[test]
    #[allow(
        clippy::exit,
        reason = "This test subprocess exits without cleanup to exercise WAL recovery"
    )]
    fn wal_cut_child() -> Result<(), AppError> {
        let Some(home) = std::env::var_os("IRMIND_TEST_WITNESS_CUT_HOME") else {
            return Ok(());
        };
        let home = PathBuf::from(home);
        let cut = std::env::var("IRMIND_TEST_WITNESS_CUT_POINT").map_err(crate::storage)?;
        let id =
            CaseId::parse("44444444-4444-4444-4444-444444444444").map_err(|_| reconciliation())?;
        let old = CaseHead {
            sequence: 14,
            hash: [3; 32],
        };
        let next = CaseHead {
            sequence: 38,
            hash: [4; 32],
        };
        let mut witness = open(&home)?;
        witness.journal = Some(journal::WitnessJournal::open(&home)?);
        let token = witness.prepare_and_stage_successor(&id, Some(old), next)?;
        if cut == "intent" {
            std::process::exit(77);
        }
        let database =
            rusqlite::Connection::open(home.join("case.sqlite3")).map_err(crate::storage)?;
        database
            .execute_batch("PRAGMA synchronous=FULL; UPDATE head SET sequence=38;")
            .map_err(crate::storage)?;
        if cut == "case" {
            std::process::exit(77);
        }
        witness.promote_staged_successor(&id, next, token)?;
        std::process::exit(77);
    }

    #[test]
    fn altered_staged_successor_cannot_replace_the_durable_intent() -> Result<(), AppError> {
        let home = tempfile::tempdir().map_err(crate::storage)?;
        let id =
            CaseId::parse("44444444-4444-4444-4444-444444444444").map_err(|_| reconciliation())?;
        let witness = open(home.path())?;
        let candidate = CaseHead {
            sequence: 1,
            hash: [1; 32],
        };
        let successor = witness.prepare_and_stage_successor(&id, None, candidate)?;
        fs::write(
            successor.as_ref().ok_or_else(reconciliation)?.path(),
            b"synthetic damaged successor",
        )
        .map_err(crate::storage)?;
        assert!(
            witness
                .promote_staged_successor(&id, candidate, successor)
                .is_err()
        );
        assert_eq!(
            witness.observe(&id, candidate, true)?,
            CaseHeadObservation::Recovered
        );
        Ok(())
    }

    #[test]
    fn new_case_and_tombstone_have_distinct_recovery_states() -> Result<(), AppError> {
        let root = tempfile::tempdir().map_err(crate::storage)?;
        let case =
            CaseId::parse("44444444-4444-4444-4444-444444444444").map_err(|_| reconciliation())?;
        let first = CaseHead {
            sequence: 1,
            hash: [5; 32],
        };
        let witnesses = open(root.path())?;
        assert!(witnesses.prepare(&case, Some(first), first).is_err());
        witnesses.prepare(&case, None, first)?;
        drop(witnesses);
        let reopened = open(root.path())?;
        assert_eq!(
            reopened.observe(&case, first, false)?,
            CaseHeadObservation::Recovered
        );
        reopened.write(&case, CaseHeadRecord::Deleted(first))?;
        assert!(reopened.observe(&case, first, true).is_err());
        Ok(())
    }
}
