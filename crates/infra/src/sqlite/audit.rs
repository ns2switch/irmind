use super::codec::{append_entry_tx, map_entry, map_operation};
use super::*;

impl LocalStore {
    /// Actor names select keys from the trusted keystore. They never supply
    /// signing keys or establish the validity of an audit entry.
    pub fn case_audit_actors(&self) -> Result<Vec<Actor>, AppError> {
        let conn = self.conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT a.actor FROM audit a JOIN cases c ON a.case_id = c.id
                   WHERE NOT EXISTS (SELECT 1 FROM case_deletion d WHERE d.case_id = c.id)
                 UNION
                 SELECT a.actor FROM operational_audit a JOIN cases c ON a.case_id = c.id
                   WHERE NOT EXISTS (SELECT 1 FROM case_deletion d WHERE d.case_id = c.id)",
            )
            .map_err(storage)?;
        stmt.query_map([], |row| {
            let name: String = row.get(0)?;
            Actor::parse_storage(&name).map_err(|_| rusqlite::Error::InvalidQuery)
        })
        .map_err(storage)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(storage)
    }
}

impl AuditLog for LocalStore {
    fn last_entry(&self, id: &CaseId) -> Result<Option<SignedEntry>, AppError> {
        self.conn()?.query_row("SELECT case_id,seq,at,actor,origin,kind,payload,evidence,prev,hash,sig,public_key FROM audit WHERE case_id=?1 ORDER BY seq DESC LIMIT 1", [id.as_str()], map_entry)
            .optional().map_err(storage)
    }

    fn observe_verified_head(
        &self,
        id: &CaseId,
        head: irmind_app::case_head::CaseHead,
    ) -> Result<Option<irmind_app::case_head::CaseHeadObservation>, AppError> {
        self.observe_case_head(id, head)
    }

    fn check_existing_head(
        &self,
        id: &CaseId,
        head: irmind_app::case_head::CaseHead,
    ) -> Result<(), AppError> {
        self.check_case_head_prefix(id, head)
    }

    fn transact(&self, entry: &SignedEntry, mutation: CaseMutation) -> Result<(), AppError> {
        if self
            .seal_dir
            .join(format!("{}.json", entry.case_id))
            .exists()
        {
            return Err(AppError::Sealed);
        }
        let mut conn = self.conn()?;
        let tx = conn.transaction().map_err(storage)?;
        if let CaseMutation::Create(case) = &mutation {
            if case.id.as_str() != entry.case_id
                || case.sealed
                || entry.kind != irmind_domain::AuditEventKind::CaseCreated
                || entry.actor != Actor::Analyst
            {
                return Err(AppError::Fixed(irmind_app::FixedAppError::AdapterPolicy(
                    irmind_app::AdapterPolicyError::InvalidCaseCreationTransaction,
                )));
            }
            tx.execute(
                "INSERT INTO cases (id,title,scope,severity) VALUES (?1,?2,?3,?4)",
                params![
                    case.id.as_str(),
                    case.title,
                    case.scope,
                    case.severity.as_str()
                ],
            )
            .map_err(storage)?;
        }
        append_entry_tx(&tx, entry)?;
        match mutation {
            CaseMutation::None | CaseMutation::Create(_) => {}
            CaseMutation::Scope { id, new_scope } => {
                if entry.case_id != id.as_str()
                    || entry.kind != irmind_domain::AuditEventKind::CaseScopeChanged
                    || entry.actor != Actor::Analyst
                {
                    return Err(AppError::Fixed(irmind_app::FixedAppError::AdapterPolicy(
                        irmind_app::AdapterPolicyError::InvalidCaseScopeTransaction,
                    )));
                }
                let changed = tx
                    .execute(
                        "UPDATE cases SET scope=?1 WHERE id=?2 AND sealed=0",
                        params![new_scope, id.as_str()],
                    )
                    .map_err(storage)?;
                if changed != 1 {
                    return Err(AppError::Sealed);
                }
            }
            CaseMutation::Seal { id, seal } => stage_seal(&tx, entry, &id, &seal)?,
        }
        self.commit_case_entries(tx, entry, entry)
    }

    fn append_batch(&self, entries: &[SignedEntry]) -> Result<(), AppError> {
        let first = entries
            .first()
            .ok_or_else(|| storage_reason("empty audit batch"))?;
        CaseId::parse(&first.case_id).map_err(|_| storage_reason("invalid audit batch case"))?;
        if entries.iter().any(|entry| entry.case_id != first.case_id) {
            return Err(storage_reason("audit batch spans multiple cases"));
        }
        if self
            .seal_dir
            .join(format!("{}.json", first.case_id))
            .exists()
        {
            return Err(AppError::Sealed);
        }
        let mut conn = self.conn()?;
        let tx = conn.transaction().map_err(storage)?;
        for entry in entries {
            append_entry_tx(&tx, entry)?;
        }
        let last = entries
            .last()
            .ok_or_else(|| storage_reason("empty audit batch"))?;
        self.commit_case_entries(tx, first, last)
    }

    fn append_source_query_dispatch(
        &self,
        dispatch: &irmind_app::source_queries::SourceQueryDispatch<'_>,
    ) -> Result<(), AppError> {
        self.append_coordinated_query(
            dispatch.entries,
            dispatch.source,
            dispatch.limits,
            dispatch.reservation,
        )
    }

    fn entries(&self, id: &CaseId) -> Result<Vec<SignedEntry>, AppError> {
        let mut entries = Vec::new();
        self.for_each_audit_entry(id, |entry| {
            entries.push(entry);
            Ok(())
        })?;
        Ok(entries)
    }

    fn visit_audit_prefix(
        &self,
        id: &CaseId,
        visitor: &mut dyn FnMut(SignedEntry) -> Result<(), AppError>,
    ) -> Result<usize, AppError> {
        self.for_each_audit_entry_with_limit(id, Some(1024 * 1024), visitor)
    }

    fn visit_workspace_entries(
        &self,
        id: &CaseId,
        accepts_kind: &dyn Fn(irmind_domain::AuditEventKind) -> bool,
        visitor: &mut dyn FnMut(SignedEntry) -> Result<(), AppError>,
    ) -> Result<Option<usize>, AppError> {
        self.reject_deleted(id)?;
        {
            let conn = self.conn()?;
            let mut statement = conn
                .prepare("SELECT DISTINCT kind FROM audit WHERE case_id=?1")
                .map_err(storage)?;
            let kinds = statement
                .query_map([id.as_str()], |row| row.get::<_, String>(0))
                .map_err(storage)?;
            for kind in kinds {
                let kind = kind.map_err(storage)?;
                if !irmind_domain::AuditEventKind::parse(&kind).is_ok_and(accepts_kind) {
                    return Ok(None);
                }
            }
        }
        self.for_each_audit_entry(id, visitor).map(Some)
    }

    fn last_operation(&self, id: &CaseId) -> Result<Option<SignedOperation>, AppError> {
        self.conn()?.query_row("SELECT case_id,seq,at,actor,operation,prev,hash,sig,public_key FROM operational_audit WHERE case_id=?1 ORDER BY seq DESC LIMIT 1", [id.as_str()], map_operation)
            .optional().map_err(storage)
    }

    fn append_operation(&self, entry: &SignedOperation) -> Result<(), AppError> {
        if self.head_witness_configured {
            let id = CaseId::parse(&entry.case_id).map_err(|_| AppError::InvalidCaseId)?;
            let head = self.last_entry(&id)?.ok_or(AppError::InvalidChain(0))?;
            self.require_verified_write_base(&id, (&head).into())?;
        }
        let mut conn = self.conn()?;
        let tx = conn.transaction().map_err(storage)?;
        let last: Option<(u64, Vec<u8>)> = tx
            .query_row(
                "SELECT seq,hash FROM operational_audit WHERE case_id=?1 ORDER BY seq DESC LIMIT 1",
                [&entry.case_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(storage)?;
        let (next, prev) = last.map_or((1, vec![0u8; 32]), |(seq, hash)| (seq + 1, hash));
        if entry.seq != next
            || entry.prev.as_slice() != prev
            || sha256(&entry.canonical()) != entry.hash
        {
            return Err(storage_reason(
                "operational audit sequence or hash mismatch",
            ));
        }
        verify_signature(&entry.public_key, &entry.hash, &entry.sig)?;
        tx.execute("INSERT INTO operational_audit (case_id,seq,at,actor,operation,prev,hash,sig,public_key) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![entry.case_id, entry.seq, entry.at, entry.actor.as_storage(), entry.operation,
                entry.prev.as_slice(), entry.hash.as_slice(), entry.sig, entry.public_key]).map_err(storage)?;
        tx.commit().map_err(storage)
    }

    fn operations(&self, id: &CaseId) -> Result<Vec<SignedOperation>, AppError> {
        let mut operations = Vec::new();
        self.visit_operations(id, &mut |entry| {
            operations.push(entry);
            Ok(())
        })?;
        Ok(operations)
    }

    fn visit_operations(
        &self,
        id: &CaseId,
        visitor: &mut dyn FnMut(SignedOperation) -> Result<(), AppError>,
    ) -> Result<(), AppError> {
        let conn = self.conn()?;
        let mut stmt = conn
            .prepare("SELECT case_id,seq,at,actor,operation,prev,hash,sig,public_key FROM operational_audit WHERE case_id=?1 ORDER BY seq")
            .map_err(storage)?;
        for entry in stmt
            .query_map([id.as_str()], map_operation)
            .map_err(storage)?
        {
            visitor(entry.map_err(storage)?)?;
        }
        Ok(())
    }

    fn lock_global_operations(&self) -> Result<Box<dyn CaseLock>, AppError> {
        let path = self.lock_dir.join("global-operations.lock");
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let file = options.open(&path).map_err(storage)?;
        private_file(&path).map_err(storage)?;
        file.lock_exclusive().map_err(storage)?;
        Ok(Box::new(HeldCaseFile { _file: file }))
    }

    fn global_operations(&self) -> Result<Vec<SignedOperation>, AppError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare("SELECT ?1 AS case_id,seq,at,actor,operation,prev,hash,sig,public_key FROM global_operational_audit ORDER BY seq").map_err(storage)?;
        stmt.query_map([GLOBAL_OPERATION_SCOPE], map_operation)
            .map_err(storage)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(storage)
    }

    fn append_global_operation(&self, entry: &SignedOperation) -> Result<(), AppError> {
        let mut conn = self.conn()?;
        let tx = conn.transaction().map_err(storage)?;
        super::codec::append_global_operation_tx(&tx, entry)?;
        tx.commit().map_err(storage)
    }
}

impl LocalStore {
    pub(crate) fn check_stored_case_format(&self, id: &CaseId) -> Result<Vec<u8>, AppError> {
        self.checked_case_root(id).map(|entry| entry.public_key)
    }

    pub(crate) fn checked_case_root(&self, id: &CaseId) -> Result<SignedEntry, AppError> {
        let first = self
            .conn()?
            .query_row(
                "SELECT case_id,seq,at,actor,origin,kind,payload,evidence,prev,hash,sig,public_key
             FROM audit WHERE case_id=?1 AND seq=1
             AND length(CAST(payload AS BLOB)) <= ?2 AND length(origin) <= 32
             AND evidence IS NULL AND length(public_key)=32 AND length(sig)=64",
                params![
                    id.as_str(),
                    irmind_app::case_format::MAX_CASE_ROOT_BYTES as u64
                ],
                map_entry,
            )
            .optional()
            .map_err(storage)?
            .ok_or(AppError::InvalidChain(1))?;
        check_root(&first)?;
        Ok(first)
    }

    pub(crate) fn for_each_audit_entry(
        &self,
        id: &CaseId,
        visitor: impl FnMut(SignedEntry) -> Result<(), AppError>,
    ) -> Result<usize, AppError> {
        self.for_each_audit_entry_with_limit(id, None, visitor)
    }

    fn for_each_audit_entry_with_limit(
        &self,
        id: &CaseId,
        max_payload: Option<usize>,
        mut visitor: impl FnMut(SignedEntry) -> Result<(), AppError>,
    ) -> Result<usize, AppError> {
        let conn = self.conn()?;
        let mut statement = conn.prepare("SELECT case_id,seq,at,actor,origin,kind,payload,evidence,prev,hash,sig,public_key FROM audit WHERE case_id=?1 ORDER BY seq").map_err(storage)?;
        let mut count = 0usize;
        let mut rows = statement.query([id.as_str()]).map_err(storage)?;
        while let Some(row) = rows.next().map_err(storage)? {
            if let Some(max) = (count == 0)
                .then_some(irmind_app::case_format::MAX_CASE_ROOT_BYTES)
                .or(max_payload)
            {
                let payload = row.get_ref(6).map_err(storage)?;
                if !matches!(payload, rusqlite::types::ValueRef::Text(text)
                    if text.len() <= max)
                {
                    return Err(AppError::InvalidChain(count as u64 + 1));
                }
            }
            let entry = map_entry(row).map_err(storage)?;
            if count == 0 {
                check_root(&entry)?;
            }
            visitor(entry)?;
            count = count
                .checked_add(1)
                .ok_or_else(|| storage_reason("too many audit entries"))?;
        }
        Ok(count)
    }
}

fn check_root(entry: &SignedEntry) -> Result<(), AppError> {
    if entry.payload.len() > irmind_app::case_format::MAX_CASE_ROOT_BYTES
        || entry.origin.len() > 32
        || entry.evidence.is_some()
        || entry.public_key.len() != 32
        || entry.sig.len() != 64
        || sha256(&entry.canonical()) != entry.hash
    {
        return Err(AppError::InvalidChain(entry.seq));
    }
    verify_signature(&entry.public_key, &entry.hash, &entry.sig)
        .map_err(|_| AppError::InvalidChain(entry.seq))?;
    irmind_app::case_format::admit_case_root(entry)
}

fn stage_seal(
    tx: &Transaction<'_>,
    entry: &SignedEntry,
    id: &CaseId,
    seal: &CaseSeal,
) -> Result<(), AppError> {
    if entry.case_id != id.as_str()
        || entry.kind != irmind_domain::AuditEventKind::CaseSealed
        || entry.actor != Actor::Analyst
        || seal.seq != entry.seq
        || seal.hash != entry.hash
        || seal.public_key != entry.public_key
        || seal.analyst_key_fingerprint != hex(&sha256(&entry.public_key))
    {
        return Err(AppError::Fixed(irmind_app::FixedAppError::AdapterPolicy(
            irmind_app::AdapterPolicyError::InvalidCaseSealTransaction,
        )));
    }
    verify_signature(
        &seal.public_key,
        &irmind_app::seal_challenge(id, seal.seq, &seal.hash, &entry.payload),
        &seal.sig,
    )
    .map_err(|_| AppError::InvalidChain(entry.seq))?;
    let data = serde_json::to_string(seal).map_err(storage)?;
    tx.execute(
        "INSERT INTO seal_intent(case_id,data) VALUES (?1,?2)",
        params![id.as_str(), data],
    )
    .map_err(storage)?;
    let changed = tx
        .execute(
            "UPDATE cases SET sealed=1, seal_pending=1 WHERE id=?1 AND sealed=0",
            [id.as_str()],
        )
        .map_err(storage)?;
    if changed != 1 {
        return Err(AppError::Sealed);
    }
    Ok(())
}
