use super::{
    Actor, AppError, AuditLog, CancellationToken, CaseId, CaseSeal, EvidenceStore, LocalStore,
    OpenOptions, OptionalExtension, Repository, Write, fs, hex, json, private_file, seal_challenge,
    sha256, storage, storage_reason, verify_case_metadata, verify_signature,
};
use irmind_app::LargeCaseStore;

impl LocalStore {
    pub(crate) fn reconcile_pending_seals(&self) -> Result<(), AppError> {
        let ids = {
            let conn = self.conn()?;
            let mut stmt = conn
                .prepare("SELECT id FROM cases WHERE seal_pending=1 ORDER BY id")
                .map_err(storage)?;
            stmt.query_map([], |row| row.get::<_, String>(0))
                .map_err(storage)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(storage)?
        };
        for raw in ids {
            let Ok(id) = CaseId::parse(&raw) else {
                continue;
            };
            let Ok(_case_lock) = self.lock_case(&id) else {
                continue;
            };
            // A failed recovery leaves seal_pending set; verify reports the case as inconsistent.
            let _ = self.recover_pending_seal(&id);
        }
        Ok(())
    }

    fn recover_pending_seal(&self, id: &CaseId) -> Result<(), AppError> {
        let case = self.get_case(id)?;
        let entries = self.entries(id)?;
        verify_case_metadata(&case.title, case.severity, &case.scope, &entries)?;
        let mut previous = [0u8; 32];
        for (index, entry) in entries.iter().enumerate() {
            if entry.case_id != id.as_str()
                || entry.seq != index as u64 + 1
                || entry.prev != previous
                || sha256(&entry.canonical()) != entry.hash
            {
                return Err(AppError::InvalidChain(entry.seq));
            }
            verify_signature(&entry.public_key, &entry.hash, &entry.sig)?;
            previous = entry.hash;
        }
        let last = entries.last().ok_or(AppError::InvalidChain(0))?;
        if !case.sealed
            || last.kind != irmind_domain::AuditEventKind::CaseSealed
            || last.actor != Actor::Analyst
        {
            return Err(AppError::InvalidChain(last.seq));
        }
        let cancel = CancellationToken::new();
        if entries
            .iter()
            .any(|entry| entry.kind.is_source_query_lifecycle())
        {
            replay_source_queries(&entries, &self.global_operations()?, &cancel)?
                .verify_capture_files(self, &cancel)?;
        }
        let blobs = self.evidence_hashes(id)?;
        let hashes = irmind_app::seal_inventory(&entries, &blobs)?;
        if last.payload != hashes.join(",") {
            return Err(AppError::InvalidChain(last.seq));
        }
        for hash in &blobs {
            let bytes = self.get_evidence(id, hash)?;
            if hex(&sha256(&bytes)) != *hash {
                return Err(AppError::EvidenceMismatch(hash.clone()));
            }
        }
        for artifact in irmind_app::artifact_catalog(&entries)?.all {
            self.parquet
                .verify_artifact(id, &artifact, &CancellationToken::new())?;
        }
        for entry in &entries {
            if let Some(hash) = &entry.evidence
                && !hashes.contains(hash)
            {
                return Err(AppError::EvidenceMismatch(hash.clone()));
            }
        }
        let intent: String = self
            .conn()?
            .query_row(
                "SELECT data FROM seal_intent WHERE case_id=?1",
                [id.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(storage)?
            .ok_or(AppError::InvalidChain(last.seq))?;
        let expected: CaseSeal = serde_json::from_str(&intent).map_err(storage)?;
        self.validate_seal(id, &expected)?;
        if let Some(seal) = self.read_seal_file(id)? {
            if seal != expected {
                return Err(AppError::InvalidChain(last.seq));
            }
            irmind_fs::sync_directory(&self.seal_dir).map_err(storage)?;
            self.finish_seal(id)?;
        } else {
            self.write_seal_bytes_atomic(id, &expected)?;
        }
        self.clean_seal_temporaries(id)
    }

    fn clean_seal_temporaries(&self, id: &CaseId) -> Result<(), AppError> {
        let prefix = format!(".{}.", id.as_str());
        for item in fs::read_dir(&self.seal_dir).map_err(storage)? {
            let item = item.map_err(storage)?;
            let name = item.file_name();
            let name = name.to_string_lossy();
            if name.starts_with(&prefix) && name.ends_with(".tmp") {
                fs::remove_file(item.path()).map_err(storage)?;
            }
        }
        Ok(())
    }

    fn finish_seal(&self, id: &CaseId) -> Result<(), AppError> {
        self.conn()?
            .execute(
                "UPDATE cases SET seal_pending=0 WHERE id=?1 AND sealed=1 AND seal_pending=1",
                [id.as_str()],
            )
            .map_err(storage)?;
        Ok(())
    }

    pub(crate) fn validate_seal(&self, id: &CaseId, seal: &CaseSeal) -> Result<(), AppError> {
        if !self.get_case(id)?.sealed {
            return Err(AppError::Fixed(irmind_app::FixedAppError::AdapterPolicy(
                irmind_app::AdapterPolicyError::CaseStateIsNotSealed,
            )));
        }
        let entry = self.last_entry(id)?.ok_or(AppError::InvalidChain(0))?;
        if entry.kind != irmind_domain::AuditEventKind::CaseSealed
            || entry.actor != Actor::Analyst
            || seal.seq != entry.seq
            || seal.hash != entry.hash
            || seal.public_key != entry.public_key
            || seal.analyst_key_fingerprint != hex(&sha256(&entry.public_key))
            || entry.payload != self.committed_seal_inventory(id)?
        {
            return Err(AppError::InvalidChain(entry.seq));
        }
        verify_signature(
            &seal.public_key,
            &seal_challenge(id, seal.seq, &seal.hash, &entry.payload),
            &seal.sig,
        )
        .map_err(|_| AppError::InvalidChain(entry.seq))
    }

    fn committed_seal_inventory(&self, id: &CaseId) -> Result<String, AppError> {
        let copied = self.evidence_hashes(id)?;
        let mut inventory = irmind_app::SealInventoryBuilder::default();
        let mut batches = Some(irmind_app::IngestionBatches::default());
        self.for_each_audit_entry(id, |entry| {
            if let Some(batch) = &mut batches {
                if batch.accept(&entry)? {
                    inventory.accept(&entry)?;
                } else {
                    batches = None;
                }
            }
            Ok(())
        })?;
        if !batches.is_some_and(|batch| batch.complete()) {
            return Ok(irmind_app::seal_inventory(&self.entries(id)?, &copied)?.join(","));
        }
        if !inventory.has_mapped_artifacts() {
            return Ok(copied.join(","));
        }
        for hash in copied {
            inventory.add_evidence(&hash)?;
        }
        inventory
            .commitment()?
            .encode()
            .map_err(|_| AppError::InvalidChain(0))
    }

    pub(crate) fn write_seal_bytes_atomic(
        &self,
        id: &CaseId,
        seal: &CaseSeal,
    ) -> Result<(), AppError> {
        let path = self.seal_dir.join(format!("{}.json", id.as_str()));
        if path.exists() {
            return Err(storage_reason("case seal already exists"));
        }
        let mut value = json!({"case_id": id.as_str(), "seq": seal.seq, "hash": hex(&seal.hash), "signature": hex(&seal.sig), "public_key": hex(&seal.public_key), "analyst_key_fingerprint": seal.analyst_key_fingerprint});
        value.sort_all_objects();
        let bytes = serde_json::to_vec_pretty(&value).map_err(storage)?;
        let temporary =
            self.seal_dir
                .join(format!(".{}.{}.tmp", id.as_str(), rand::random::<u64>()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let result = (|| {
            let mut file = options.open(&temporary).map_err(storage)?;
            private_file(&temporary).map_err(storage)?;
            file.write_all(&bytes).map_err(storage)?;
            file.sync_all().map_err(storage)?;
            drop(file);
            irmind_fs::durable_rename(&temporary, &path).map_err(storage)?;
            irmind_fs::sync_directory(&self.seal_dir).map_err(storage)?;
            self.finish_seal(id)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }
}

pub(super) fn replay_source_queries<'a>(
    entries: &'a [irmind_app::SignedEntry],
    operations: &'a [irmind_app::SignedOperation],
    cancel: &CancellationToken,
) -> Result<irmind_app::source_queries::SourceQueryJournal<'a>, AppError> {
    let mut verifier = crate::LocalVerifier {
        trusted: std::collections::BTreeMap::new(),
    };
    for entry in entries {
        // Callers authenticate the chain first. Pin the first key for each
        // actor so journal authentication cannot switch keys mid-case.
        verifier = verifier.with_trusted_key(&entry.actor, &entry.public_key)?;
    }
    let journal = irmind_app::source_queries::SourceQueryJournal::replay(
        entries, operations, &verifier, cancel,
    )?;
    journal.verify_source_links(entries)?;
    Ok(journal)
}
