use super::{
    EngineEvent, EngineEventBatch, EngineEventSubscription, EventCursor, invalid, position,
    projection,
};
use crate::subagents::{
    BranchChunkRef, CheckedBranchChunk, SubagentCheckpointV1, SubagentJournal, SubagentRecord,
};
use crate::{AppError, AuditEventKind, CancellationToken, CaseId, Engine, SignedEntry};

pub(super) struct Subscription {
    engine: Engine<'static>,
    case: CaseId,
    generation: Option<[u8; 32]>,
    tasks: std::collections::BTreeMap<super::SubagentDigest, TaskPresentation>,
}
impl Subscription {
    pub(super) const fn new(engine: Engine<'static>, case: CaseId) -> Self {
        Self {
            engine,
            case,
            generation: None,
            tasks: std::collections::BTreeMap::new(),
        }
    }
    fn authenticate(
        &mut self,
        entries: &[SignedEntry],
        generation: [u8; 32],
        through: u64,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        if self.generation == Some(generation) {
            return Ok(());
        }
        let mut journal =
            SubagentJournal::for_verification(self.case.clone()).map_err(|_| invalid())?;
        let mut skills = crate::SkillReceiptVerifier::default();
        let services = self.engine.skills.as_ref().ok_or_else(invalid)?;
        let mut replay = EventFingerprint::new();
        self.visit_entries(&mut |entry| {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            if entry.seq > through {
                return Ok(());
            }
            replay.accept(&entry);
            journal.accept(&entry, self.engine.verifier.as_ref())?;
            skills.accept(&entry, services.compiler.as_ref())
        })?;
        if replay.finish() != generation {
            return Err(invalid());
        }
        let ports = self.engine.subagents.as_ref().ok_or_else(invalid)?;
        journal.verify_stored_branches(
            ports.branches.as_ref(),
            self.engine.verifier.as_ref(),
            &mut skills,
            services.compiler.as_ref(),
            cancel,
        )?;
        self.tasks = presentations(entries)?;
        self.generation = Some(generation);
        Ok(())
    }
    fn visit_entries(
        &self,
        visit: &mut dyn FnMut(SignedEntry) -> Result<(), AppError>,
    ) -> Result<(), AppError> {
        if self
            .engine
            .audit_log
            .visit_workspace_entries(&self.case, &|_| true, visit)?
            .is_none()
        {
            for entry in self.engine.audit_log.entries(&self.case)? {
                visit(entry)?;
            }
        }
        Ok(())
    }

    fn events(
        &self,
        entry: &SignedEntry,
        cancel: &CancellationToken,
    ) -> Result<Vec<EngineEvent>, AppError> {
        let mut events = Vec::new();
        if entry.kind == AuditEventKind::SubagentCheckpointV1 {
            let checkpoint: SubagentCheckpointV1 = projection::decode(entry)?;
            let reference = BranchChunkRef::new(checkpoint.chunk_sha256, checkpoint.chunk_bytes)
                .map_err(|_| invalid())?;
            let ports = self.engine.subagents.as_ref().ok_or_else(invalid)?;
            let bytes = ports.branches.read(&self.case, &reference, cancel)?;
            let key = self.engine.verifier.trusted_public_key(&entry.actor)?;
            let chunk =
                CheckedBranchChunk::decode(bytes.as_bytes(), &key, self.engine.verifier.as_ref())
                    .map_err(|_| invalid())?;
            if chunk
                .checkpoint(
                    checkpoint.previous_checkpoint,
                    checkpoint.admitted_sources.clone(),
                )
                .map_err(|_| invalid())?
                .canonical()
                .map_err(|_| invalid())?
                != checkpoint.canonical().map_err(|_| invalid())?
            {
                return Err(invalid());
            }
            for (index, item) in chunk.entries().iter().enumerate() {
                events.push(projection::branch(&self.engine, entry, item, index)?);
            }
        }
        if let Some(event) = projection::main(&self.engine, entry)? {
            events.push(event);
        }
        for event in &mut events {
            if let Some(task) = event.task_id.and_then(|id| self.tasks.get(&id)) {
                event.plan_id = Some(task.plan);
                event.task_type = Some(task.type_id.clone());
                event.objective = Some(self.engine.guard.screen(&task.objective)?.text);
            }
        }
        Ok(events)
    }
}
impl EngineEventSubscription for Subscription {
    fn poll(
        &mut self,
        cursor: EventCursor,
        max: u16,
        cancel: &CancellationToken,
    ) -> Result<EngineEventBatch, AppError> {
        if cursor.session != self.engine.subagent_runtime.session
            || cursor.case != crate::sha256(self.case.as_str().as_bytes())
            || !(1..=1024).contains(&max)
        {
            return Err(invalid());
        }
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        let mut entries = Vec::new();
        let mut fingerprint = EventFingerprint::new();
        let mut last = None;
        self.visit_entries(&mut |entry| {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            fingerprint.accept(&entry);
            last = Some(entry.seq);
            if matches!(
                entry.kind,
                AuditEventKind::SubagentTypeSnapshotV1
                    | AuditEventKind::SubagentPlanV2
                    | AuditEventKind::SubagentPlanApprovalV1
                    | AuditEventKind::SubagentReservationV1
                    | AuditEventKind::SubagentCheckpointV1
                    | AuditEventKind::SubagentResultV1
                    | AuditEventKind::NeedsApproval
                    | AuditEventKind::ApprovalGranted
                    | AuditEventKind::ApprovalDenied
            ) {
                entries.push(entry);
            }
            Ok(())
        })?;
        let last = last.ok_or_else(invalid)?;
        self.authenticate(&entries, fingerprint.finish(), last, cancel)?;
        let last = position(last, 64)?;
        if cursor.position > last {
            return Err(invalid());
        }
        let mut result = EngineEventBatch {
            events: Vec::new(),
            next: cursor,
            more: false,
        };
        let mut bytes = 0;
        for entry in entries
            .iter()
            .filter(|entry| position(entry.seq, 64).is_ok_and(|at| at > cursor.position))
        {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            for event in self.events(entry, cancel)? {
                if event.cursor.position <= cursor.position {
                    continue;
                }
                if result.events.len() == usize::from(max)
                    || bytes + event.buffered_bytes() > 1024 * 1024
                {
                    result.more = true;
                    return Ok(result);
                }
                bytes += event.buffered_bytes();
                result.next = event.cursor;
                result.events.push(event);
            }
            result.next.position = position(entry.seq, 64)?;
        }
        result.next.position = last;
        Ok(result)
    }
}

struct EventFingerprint(sha2::Sha256);

impl EventFingerprint {
    fn new() -> Self {
        use sha2::Digest;
        Self(sha2::Sha256::new_with_prefix(b"irmind-event-cache-v1\0"))
    }

    fn accept(&mut self, entry: &SignedEntry) {
        use sha2::Digest;
        for bytes in [
            entry.canonical().as_slice(),
            entry.hash.as_slice(),
            entry.sig.as_slice(),
            entry.public_key.as_slice(),
        ] {
            self.0.update((bytes.len() as u64).to_be_bytes());
            self.0.update(bytes);
        }
    }

    fn finish(self) -> [u8; 32] {
        use sha2::Digest;
        self.0.finalize().into()
    }
}

struct TaskPresentation {
    plan: super::SubagentDigest,
    type_id: String,
    objective: String,
}
fn presentations(
    entries: &[SignedEntry],
) -> Result<std::collections::BTreeMap<super::SubagentDigest, TaskPresentation>, AppError> {
    use crate::subagents::{SubagentPlanV2, SubagentTypeSnapshotV1};
    let mut types = std::collections::BTreeMap::new();
    let mut tasks = std::collections::BTreeMap::new();
    for entry in entries {
        if entry.kind == AuditEventKind::SubagentTypeSnapshotV1 {
            let snapshot: SubagentTypeSnapshotV1 = projection::decode(entry)?;
            types.insert(
                snapshot.identity().map_err(|_| invalid())?,
                snapshot.definition().id().to_owned(),
            );
        } else if entry.kind == AuditEventKind::SubagentPlanV2 {
            let plan: SubagentPlanV2 = projection::decode(entry)?;
            for task in &plan.tasks {
                let type_id = types
                    .get(&task.type_snapshot_sha256)
                    .ok_or_else(invalid)?
                    .clone();
                tasks.insert(
                    task.task_id,
                    TaskPresentation {
                        plan: plan.plan_id,
                        type_id,
                        objective: task.objective.clone(),
                    },
                );
            }
        }
    }
    Ok(tasks)
}
