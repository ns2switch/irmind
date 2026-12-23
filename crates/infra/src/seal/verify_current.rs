use super::export_current::{ExportHeader, export_result};
use super::frames::{read_frame, read_hash, read_u64, verify_raw};
use super::{
    AppError, CaseId, LocalVerifier, Path, Severity, hex, seal_challenge, sha256, storage,
    storage_reason, verify_case_metadata,
};
use irmind_app::{ExportVerification, SignedEntry, SignedOperation, Verifier};
use irmind_domain::{Actor, AuditEventKind, SourceManifestV2};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufReader, Seek as _, SeekFrom};

const MAX_AUDIT_ENTRIES: u64 = 5_000_000;
const MAX_SOURCE_MANIFESTS: usize = 1_000_000;
const MAX_PACKAGE_FILE_BYTES: u64 = 2_000_000_000_000;

pub(super) fn verify_current_export(
    path: &Path,
    expected_key: Option<&str>,
) -> Result<ExportVerification, AppError> {
    let input = File::open(path).map_err(storage)?;
    let size = input.metadata().map_err(storage)?.len();
    verify_open_export(input, size, expected_key)
}

// Production always obtains size from this same opened file. Keeping the
// metadata gate here allows boundary tests without allocating huge fixtures.
fn verify_open_export(
    input: File,
    size: u64,
    expected_key: Option<&str>,
) -> Result<ExportVerification, AppError> {
    let catalog = crate::Ed25519CatalogIndexVerifier::production()?;
    verify_open_export_with_catalog(input, size, expected_key, &catalog)
}

fn verify_open_export_with_catalog(
    mut input: File,
    size: u64,
    expected_key: Option<&str>,
    catalog: &dyn irmind_app::catalog::CatalogIndexVerifier,
) -> Result<ExportVerification, AppError> {
    if size > MAX_PACKAGE_FILE_BYTES {
        return Err(storage_reason("export package exceeds size limit"));
    }
    let (header, id) = read_header(&mut input)?;
    let count = read_u64(&mut input)?;
    if count == 0 || count > MAX_AUDIT_ENTRIES {
        return Err(storage_reason("invalid audit entry count"));
    }
    let audit_start = input.stream_position().map_err(storage)?;
    let mut chain = ChainState::new();
    read_audit(&mut input, count, &id, &mut chain)?;
    chain.verify_seal(&id, &header)?;
    let cancel = irmind_app::CancellationToken::new();
    chain.verify_catalog(&mut input, &id, audit_start, count, &cancel)?;
    let fingerprint = hex(&sha256(&header.seal.public_key));
    if expected_key.is_some_and(|key| !key.eq_ignore_ascii_case(&fingerprint)) {
        return Err(AppError::Fixed(
            irmind_app::FixedAppError::AdapterSignature(
                irmind_app::AdapterSignatureError::ExportKeyDoesNotMatchExpectedFingerprint,
            ),
        ));
    }
    verify_evidence_blobs(&mut input, &mut chain)?;
    let provided_count = verify_source_frames(&mut input, &mut chain)?;
    let operations = verify_operation_frames(&mut input, &chain, &header)?;
    {
        super::mapping_proofs::read(
            &mut input,
            &chain.mapping_installations,
            &chain.verifier,
            &header.seal.public_key,
        )?;
    }
    let offsets = super::artifact_frames::verify_artifact_frames(&mut input, &chain.artifacts)?;
    verify_methodology_tail(&mut input, &mut chain, &header, catalog)?;
    let journal = irmind_app::source_queries::SourceQueryJournal::replay(
        &chain.metadata_entries,
        &operations.query_adoptions,
        &chain.verifier,
        &cancel,
    )?;
    if journal.adoptions().len() != operations.query_adoptions.len() {
        return Err(AppError::InvalidChain(header.seal.seq));
    }
    journal.verify_source_links(&chain.metadata_entries)?;
    let captures = journal.captures().collect::<Vec<_>>();
    irmind_app::source_queries::read_query_capture_section(&mut input, &captures, &cancel)?;
    verify_proof_extensions(
        &mut input,
        &chain,
        &header,
        &id,
        audit_start,
        count,
        &operations.sigma_admissions,
        &offsets,
        &cancel,
    )?;
    let mut result = export_result(
        fingerprint,
        usize::try_from(count).map_err(storage)?,
        chain.source_count,
        provided_count + captures.len(),
    );
    result.cloudtrail_aggregates_local_only = chain.cloudtrail_aggregates_local_only;
    result.source_query_limits = captures
        .iter()
        .filter_map(|receipt| receipt.limit_notice())
        .collect();
    Ok(result)
}

#[expect(
    clippy::too_many_arguments,
    reason = "binds the signed journal and artifact offsets to the same export"
)]
fn verify_proof_extensions(
    input: &mut File,
    chain: &ChainState,
    header: &ExportHeader,
    id: &CaseId,
    start: u64,
    count: u64,
    sigma_admissions: &BTreeMap<[u8; 32], SignedOperation>,
    offsets: &BTreeMap<String, u64>,
    cancel: &irmind_app::CancellationToken,
) -> Result<(), AppError> {
    let stream_reports = !chain.has_sigma
        && chain
            .catalog
            .as_ref()
            .is_some_and(irmind_app::IngestionBatches::complete);
    let proof_entries = if stream_reports {
        Vec::new()
    } else {
        chain.read_proof_history(input, id, start, count, cancel)?
    };
    let mut audit = input.try_clone().map_err(storage)?;
    let mut replay = |visit: &mut dyn FnMut(&SignedEntry) -> Result<(), AppError>| {
        chain.revisit_audit(&mut audit, id, start, count, cancel, |entry| visit(&entry))
    };
    let reports = (
        &chain.reports[..],
        &mut replay as &mut irmind_app::ReportReplay<'_>,
    );
    super::extensions::verify(
        input,
        &super::extensions::ReportVerification {
            title: &header.title,
            entries: &proof_entries,
            sigma_admissions,
            evidence: &chain.copied_evidence,
            skills: &chain.skills,
            offsets,
            mcp: &chain.mcp,
            hooks: &chain.hooks,
            verifier: &chain.verifier,
            analyst: &header.seal.public_key,
        },
        stream_reports.then_some(reports),
        cancel,
    )
}

fn read_audit(
    input: &mut File,
    count: u64,
    id: &CaseId,
    chain: &mut ChainState,
) -> Result<(), AppError> {
    const BATCH_ENTRIES: usize = 4_096;
    const BATCH_BYTES: usize = 16 * 1024 * 1024;
    let cancel = irmind_app::CancellationToken::new();
    let workers = std::thread::available_parallelism().map_or(1, |n| n.get().min(4));
    let mut stream = BufReader::with_capacity(128 * 1024, input);
    let mut ordinal = 0;
    let mut batch: Vec<SignedEntry> = Vec::new();
    while ordinal < count {
        let mut bytes = 0;
        while batch.len() < BATCH_ENTRIES
            && ordinal + (batch.len() as u64) < count
            && bytes < BATCH_BYTES
        {
            let frame = read_frame(&mut stream)?;
            bytes += frame.len();
            batch.push(serde_json::from_slice(&frame).map_err(storage)?);
        }
        irmind_app::check_case_prefix_entries(&batch, workers, &cancel, |_, _, entry| {
            if sha256(&entry.canonical()) != entry.hash {
                return Err(AppError::InvalidChain(entry.seq));
            }
            chain
                .verifier
                .verify(&entry.public_key, &entry.hash, &entry.sig)
                .map_err(|_| AppError::InvalidChain(entry.seq))
        })?;
        for entry in batch.drain(..) {
            chain.accept(id, ordinal, entry)?;
            ordinal += 1;
        }
    }
    // Return the file to the first non-audit byte if buffering read ahead.
    let end = stream.stream_position().map_err(storage)?;
    stream
        .into_inner()
        .seek(SeekFrom::Start(end))
        .map_err(storage)?;
    Ok(())
}

fn read_header(input: &mut File) -> Result<(ExportHeader, CaseId), AppError> {
    irmind_app::case_format::read_export_magic(input)?;
    let encoded_header = read_frame(input)?;
    let header: ExportHeader = serde_json::from_slice(&encoded_header).map_err(storage)?;
    irmind_app::case_format::check_export_header_version(header.version)?;
    let id = CaseId::parse(&header.case_id)
        .ok()
        .filter(|id| {
            id.as_str().bytes().enumerate().all(|(index, byte)| {
                if matches!(index, 8 | 13 | 18 | 23) {
                    byte == b'-'
                } else {
                    matches!(byte, b'0'..=b'9' | b'a'..=b'f')
                }
            })
        })
        .ok_or_else(|| storage_reason("invalid case id in export"))?;
    Ok((header, id))
}

fn verify_methodology_tail(
    input: &mut File,
    chain: &mut ChainState,
    header: &ExportHeader,
    catalog: &dyn irmind_app::catalog::CatalogIndexVerifier,
) -> Result<(), AppError> {
    let proofs = super::skill_proofs::read(
        input,
        &chain.skills,
        &chain.verifier,
        &header.seal.public_key,
    )?;
    super::catalog_proofs::read(
        input,
        &mut chain.skills,
        &proofs,
        &chain.verifier,
        &header.seal.public_key,
        catalog,
    )?;
    super::subagent_branches::read(
        input,
        chain.subagents.as_ref().ok_or(AppError::InvalidChain(0))?,
        &chain.verifier,
        &mut chain.skills,
    )?;
    Ok(())
}

#[cfg(test)]
pub(crate) fn verify_export_with_catalog(
    path: &Path,
    expected_key: Option<&str>,
    catalog: &dyn irmind_app::catalog::CatalogIndexVerifier,
) -> Result<ExportVerification, AppError> {
    let input = File::open(path).map_err(storage)?;
    let size = input.metadata().map_err(storage)?.len();
    verify_open_export_with_catalog(input, size, expected_key, catalog)
}

struct ScopedOperations {
    query_adoptions: Vec<SignedOperation>,
    sigma_admissions: BTreeMap<[u8; 32], SignedOperation>,
}

fn verify_operation_frames(
    input: &mut File,
    chain: &ChainState,
    header: &ExportHeader,
) -> Result<ScopedOperations, AppError> {
    let count = read_u64(input)?;
    if count > MAX_AUDIT_ENTRIES {
        return Err(storage_reason("too many operational entries"));
    }
    let mut previous = [0; 32];
    let mut previous_global = None;
    let mut operations = ScopedOperations {
        query_adoptions: Vec::new(),
        sigma_admissions: BTreeMap::new(),
    };
    for index in 0..count {
        let operation: SignedOperation =
            serde_json::from_slice(&read_frame(input)?).map_err(storage)?;
        if operation.case_id == irmind_app::GLOBAL_OPERATION_SCOPE {
            if previous_global.is_some_and(|prior| prior >= operation.hash) {
                return Err(AppError::InvalidChain(operation.seq));
            }
            previous_global = Some(operation.hash);
            if irmind_app::v10_proofs::sigma_pack_operation(&operation)?.is_some() {
                irmind_app::v10_proofs::verify_sigma_pack_operation(&operation, &chain.verifier)?;
                operations
                    .sigma_admissions
                    .insert(operation.hash, operation);
            } else {
                // The query journal authenticates its proofs and requires references.
                operations.query_adoptions.push(operation);
            }
            continue;
        }
        if previous_global.is_some()
            || operation.case_id != header.case_id
            || operation.seq != index + 1
            || operation.prev != previous
            || sha256(&operation.canonical()) != operation.hash
            || chain.verifier.trusted_public_key(&operation.actor)? != operation.public_key
        {
            return Err(AppError::InvalidChain(operation.seq));
        }
        chain
            .verifier
            .verify(&operation.public_key, &operation.hash, &operation.sig)
            .map_err(|_| AppError::InvalidChain(operation.seq))?;
        previous = operation.hash;
    }
    if chain.source_hashes.iter().any(|hash| {
        !chain.artifact_sources.contains(hash) && !chain.empty_source_hashes.contains(hash)
    }) {
        return Err(AppError::InvalidChain(header.seal.seq));
    }
    Ok(operations)
}

fn verify_evidence_blobs(input: &mut File, chain: &mut ChainState) -> Result<(), AppError> {
    let evidence_count = read_u64(input)?;
    if evidence_count > MAX_SOURCE_MANIFESTS as u64 {
        return Err(storage_reason("too many copied evidence blobs"));
    }
    let mut evidence_hashes = BTreeSet::new();
    for _ in 0..evidence_count {
        let hash = read_hash(input)?;
        let size = read_u64(input)?;
        if size > 50_000_000 || !evidence_hashes.insert(hash.clone()) {
            return Err(storage_reason("invalid copied evidence frame"));
        }
        verify_raw(input, size, &hash)?;
    }
    let last = chain.last.as_ref().ok_or(AppError::InvalidChain(0))?;
    let matches = if chain.inventory.has_mapped_artifacts() {
        for hash in &evidence_hashes {
            chain.inventory.add_evidence(hash)?;
        }
        chain.inventory.verify(&last.payload).is_ok()
    } else {
        evidence_hashes
            .iter()
            .cloned()
            .collect::<Vec<_>>()
            .join(",")
            == last.payload
    };
    if !matches
        || chain.referenced_evidence.iter().any(|hash| {
            !evidence_hashes.contains(hash)
                && !chain.sources.keys().any(|(source, _)| source == hash)
                && !chain.query_hashes.contains(hash)
        })
    {
        return Err(AppError::InvalidChain(last.seq));
    }
    chain.copied_evidence = evidence_hashes;
    Ok(())
}

fn verify_source_frames(input: &mut File, chain: &mut ChainState) -> Result<usize, AppError> {
    let provided = read_u64(input)?;
    let provided_count = usize::try_from(provided).map_err(storage)?;
    let originals = chain
        .source_count
        .checked_sub(chain.query_hashes.len())
        .ok_or_else(|| storage_reason("capture count differs from signed manifest"))?;
    if provided > MAX_SOURCE_MANIFESTS as u64 || (provided != 0 && provided_count != originals) {
        return Err(storage_reason(
            "source frame count differs from signed manifest",
        ));
    }
    for _ in 0..provided {
        let hash = read_hash(input)?;
        let size = read_u64(input)?;
        let key = (hash.clone(), size);
        let remaining = chain
            .sources
            .get_mut(&key)
            .ok_or_else(|| storage_reason("source frame is not in signed manifest"))?;
        if *remaining == 0 {
            return Err(storage_reason("duplicate source frame"));
        }
        *remaining -= 1;
        verify_raw(input, size, &hash)?;
    }
    if provided != 0 && chain.sources.values().any(|remaining| *remaining != 0) {
        return Err(storage_reason("missing original source frame"));
    }
    Ok(provided_count)
}

struct ChainState {
    skills: irmind_app::SkillReceiptVerifier,
    subagents: Option<irmind_app::subagents::SubagentJournal>,
    mapping_installations:
        BTreeMap<irmind_domain::EvidenceHash, irmind_app::source_mapping::MappingManifest>,
    catalog: Option<irmind_app::IngestionBatches>,
    inventory: irmind_app::SealInventoryBuilder,
    artifacts: BTreeMap<String, super::artifact_frames::ArtifactFrame>,
    previous: [u8; 32],
    verifier: LocalVerifier,
    metadata_entries: Vec<SignedEntry>,
    ingest_originals: BTreeMap<String, (u64, irmind_domain::EvidenceHash)>,
    query_hashes: BTreeSet<String>,
    cloudtrail_aggregates_local_only: bool,
    cloudtrail_evidence_head: Option<[u8; 32]>,
    last: Option<SignedEntry>,
    referenced_evidence: BTreeSet<String>,
    copied_evidence: BTreeSet<String>,
    proof_checkpoints: BTreeSet<u64>,
    reports: Vec<irmind_app::v10_proofs::ReportPublishedV1>,
    has_sigma: bool,
    audit_witness: irmind_app::AuditReplayWitness,
    sources: BTreeMap<(String, u64), usize>,
    source_hashes: BTreeSet<String>,
    evtx_sources: BTreeMap<irmind_domain::EvidenceHash, String>,
    empty_source_hashes: BTreeSet<String>,
    artifact_paths: BTreeSet<String>,
    artifact_sources: BTreeSet<String>,
    source_count: usize,
    mcp: irmind_app::mcp::McpJournal,
    hooks: irmind_app::hooks::HookJournal,
}

impl ChainState {
    fn new() -> Self {
        let mut skills = irmind_app::SkillReceiptVerifier::default();
        skills.track_report_loads();
        Self {
            skills,
            subagents: None,
            mapping_installations: BTreeMap::new(),
            catalog: Some(irmind_app::IngestionBatches::default()),
            inventory: irmind_app::SealInventoryBuilder::default(),
            artifacts: BTreeMap::new(),
            previous: [0; 32],
            verifier: LocalVerifier {
                trusted: BTreeMap::new(),
            },
            metadata_entries: Vec::new(),
            ingest_originals: BTreeMap::new(),
            query_hashes: BTreeSet::new(),
            cloudtrail_aggregates_local_only: false,
            cloudtrail_evidence_head: None,
            last: None,
            referenced_evidence: BTreeSet::new(),
            copied_evidence: BTreeSet::new(),
            proof_checkpoints: BTreeSet::new(),
            reports: Vec::new(),
            has_sigma: false,
            audit_witness: irmind_app::AuditReplayWitness::default(),
            sources: BTreeMap::new(),
            source_hashes: BTreeSet::new(),
            evtx_sources: BTreeMap::new(),
            empty_source_hashes: BTreeSet::new(),
            artifact_paths: BTreeSet::new(),
            artifact_sources: BTreeSet::new(),
            source_count: 0,
            mcp: irmind_app::mcp::McpJournal::default(),
            hooks: irmind_app::hooks::HookJournal::default(),
        }
    }

    fn accept(&mut self, id: &CaseId, index: u64, entry: SignedEntry) -> Result<(), AppError> {
        if entry.case_id != id.as_str()
            || entry.seq != index + 1
            || entry.prev != self.previous
            || (index == 0 && entry.kind != AuditEventKind::CaseCreated)
            || (index > 0 && entry.kind == AuditEventKind::CaseCreated)
            || self
                .last
                .as_ref()
                .is_some_and(|last| last.kind == AuditEventKind::CaseSealed)
        {
            return Err(AppError::InvalidChain(entry.seq));
        }
        self.verifier = self
            .verifier
            .clone()
            .with_trusted_key(&entry.actor, &entry.public_key)
            .map_err(|_| AppError::InvalidChain(entry.seq))?;
        if index == 0 {
            irmind_app::budget_status(
                std::slice::from_ref(&entry),
                &irmind_domain::PolicyRules::default(),
            )?;
        }
        if let Some(catalog) = &mut self.catalog
            && !catalog.accept(&entry)?
        {
            self.catalog = None;
        }
        self.inventory.accept(&entry)?;
        if self.subagents.is_none() {
            self.subagents = Some(
                irmind_app::subagents::SubagentJournal::for_verification(id.clone())
                    .map_err(|_| AppError::InvalidChain(entry.seq))?,
            );
        }
        self.subagents
            .as_mut()
            .ok_or(AppError::InvalidChain(entry.seq))?
            .accept(&entry, &self.verifier)?;
        super::mapping_proofs::collect(&entry, &mut self.mapping_installations)?;
        self.skills.accept(&entry, &crate::TomlSkillCompiler)?;
        self.accept_ingest_outcome(&entry)?;
        self.hooks.accept(&entry)?;
        self.mcp
            .accept(&entry, |source| self.source_hashes.contains(source))?;
        self.accept_metadata(&entry)?;
        if matches!(
            entry.kind,
            AuditEventKind::SigmaRunV2 | AuditEventKind::SigmaCaseRunAdmissionV1
        ) {
            self.has_sigma = true;
        }
        if entry.kind == AuditEventKind::SigmaRunV2 {
            self.proof_checkpoints.insert(
                irmind_app::v10_proofs::sigma_execution(&entry)?
                    .checkpoint
                    .sequence,
            );
        }
        if entry.kind == AuditEventKind::ReportPublishedV1 {
            let report = irmind_app::report_publication(&entry)?;
            self.proof_checkpoints.insert(report.checkpoint.sequence);
            self.reports.push(report);
        }
        if let Some(hash) = &entry.evidence {
            self.referenced_evidence.insert(hash.clone());
        }
        self.audit_witness.accept_verified(&entry);
        self.previous = entry.hash;
        self.last = Some(entry);
        Ok(())
    }

    fn read_proof_history(
        &self,
        input: &mut File,
        case: &CaseId,
        start: u64,
        count: u64,
        cancel: &irmind_app::CancellationToken,
    ) -> Result<Vec<SignedEntry>, AppError> {
        let Some(&last_checkpoint) = self.proof_checkpoints.last() else {
            return Ok(Vec::new());
        };
        let mut history = Vec::new();
        self.revisit_audit(input, case, start, count, cancel, |entry| {
            let receipt = matches!(
                entry.kind,
                AuditEventKind::ReportPublishedV1
                    | AuditEventKind::SigmaRunV2
                    | AuditEventKind::SigmaCaseRunAdmissionV1
            );
            if receipt
                || (entry.seq <= last_checkpoint
                    && (self.proof_checkpoints.contains(&entry.seq)
                        || entry.kind.is_mapped_custody()
                        || matches!(
                            entry.kind,
                            AuditEventKind::IngestFileOutcomeV1
                                | AuditEventKind::SourceManifestV2
                                | AuditEventKind::EvtxIngestSummaryV1
                                | AuditEventKind::SourceQueryResultV1
                                | AuditEventKind::FindingProposed
                                | AuditEventKind::FindingConfirmed
                                | AuditEventKind::FindingDismissed
                        )))
            {
                history.push(entry);
            }
            Ok(())
        })?;
        Ok(history)
    }

    fn revisit_audit(
        &self,
        input: &mut File,
        case: &CaseId,
        start: u64,
        count: u64,
        cancel: &irmind_app::CancellationToken,
        mut visit: impl FnMut(SignedEntry) -> Result<(), AppError>,
    ) -> Result<(), AppError> {
        let resume = input.stream_position().map_err(storage)?;
        input.seek(SeekFrom::Start(start)).map_err(storage)?;
        let mut previous = [0; 32];
        let mut witness = irmind_app::AuditReplayWitness::default();
        // Compare with the canonical fields and signatures authenticated
        // in read_audit, even if the package changes between reads.
        let mut stream = BufReader::with_capacity(128 * 1024, &mut *input);
        for index in 0..count {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            let entry: SignedEntry =
                serde_json::from_slice(&read_frame(&mut stream)?).map_err(storage)?;
            if entry.case_id != case.as_str() || entry.seq != index + 1 || entry.prev != previous {
                return Err(AppError::InvalidChain(entry.seq));
            }
            witness.accept_replayed(&entry)?;
            previous = entry.hash;
            visit(entry)?;
        }
        if self
            .last
            .as_ref()
            .is_none_or(|entry| entry.hash != previous)
            || !witness.matches(self.audit_witness.clone())
        {
            return Err(AppError::InvalidChain(count));
        }
        input.seek(SeekFrom::Start(resume)).map_err(storage)?;
        Ok(())
    }

    fn accept_ingest_outcome(&mut self, entry: &SignedEntry) -> Result<(), AppError> {
        use irmind_app::ingest_outcome::IngestFileOutcome;
        if let Some(IngestFileOutcome::Integrity { path, observed, .. }) =
            IngestFileOutcome::from_audit(entry)?
            && self
                .ingest_originals
                .get(&path)
                .is_some_and(|(size, hash)| {
                    *size != observed.size
                        || *hash != irmind_domain::EvidenceHash::from_bytes(observed.sha256)
                })
        {
            return Err(AppError::InvalidChain(entry.seq));
        }
        if entry.kind == AuditEventKind::SourceManifestV2 {
            let manifest = SourceManifestV2::decode(&entry.payload)
                .map_err(|_| AppError::InvalidChain(entry.seq))?
                .source;
            self.ingest_originals
                .insert(manifest.source, (manifest.size, manifest.sha256));
        }
        Ok(())
    }

    fn accept_metadata(&mut self, entry: &SignedEntry) -> Result<(), AppError> {
        if irmind_app::cloudtrail_aggregate::is_evidence_checkpoint(entry.kind) {
            self.cloudtrail_evidence_head = Some(entry.hash);
        }
        if entry.kind == AuditEventKind::CloudTrailAggregateV1 {
            return self.accept_cloudtrail_aggregate(entry);
        }
        if entry.kind.is_source_query_lifecycle() {
            if entry.kind == AuditEventKind::SourceQueryResultV1 {
                let result = irmind_app::source_queries::SourceQueryResultV1::decode(
                    entry.payload.as_bytes(),
                )?;
                if !self.query_hashes.insert(result.capture_identity().0.into()) {
                    return Err(AppError::InvalidChain(entry.seq));
                }
            }
            self.metadata_entries.push(entry.clone());
            return Ok(());
        }
        match entry.kind {
            AuditEventKind::CaseCreated
            | AuditEventKind::CaseScopeChanged
            | AuditEventKind::SourceQueryBudgetV1
            | AuditEventKind::SubagentPlanV2
            | AuditEventKind::SubagentPlanApprovalV1
            | AuditEventKind::SubagentReservationV1 => {
                self.metadata_entries.push(entry.clone());
            }
            AuditEventKind::EvidenceIngested => {
                let hash = entry
                    .evidence
                    .as_deref()
                    .ok_or(AppError::InvalidChain(entry.seq))?;
                irmind_domain::EvidenceHash::parse(hash)
                    .map_err(|_| AppError::InvalidChain(entry.seq))?;
                self.source_hashes.insert(hash.to_owned());
            }
            AuditEventKind::SourceManifestV2 => {
                let manifest = SourceManifestV2::decode(&entry.payload)
                    .map_err(|_| AppError::InvalidChain(entry.seq))?;
                if manifest.parser_id == "parser-evtx" {
                    self.evtx_sources.insert(
                        manifest
                            .identity()
                            .map_err(|_| AppError::InvalidChain(entry.seq))?,
                        manifest.source.sha256.as_str().to_owned(),
                    );
                }
                let source = manifest.source;
                if entry.evidence.is_some() || self.source_count >= MAX_SOURCE_MANIFESTS {
                    return Err(AppError::InvalidChain(entry.seq));
                }
                self.source_count += 1;
                self.source_hashes.insert(source.sha256.as_str().into());
                if self.query_hashes.contains(source.sha256.as_str()) {
                    self.metadata_entries.push(entry.clone());
                } else {
                    *self
                        .sources
                        .entry((source.sha256.as_str().into(), source.size))
                        .or_default() += 1;
                }
            }
            AuditEventKind::EvtxIngestSummaryV1 => self.accept_evtx_summary(entry)?,
            AuditEventKind::SourceRecordSetV1 => {
                let source = irmind_domain::SourceRecordSetV1::decode(&entry.payload)
                    .map_err(|_| AppError::InvalidChain(entry.seq))?;
                if self.query_hashes.contains(source.source().as_str())
                    || source.reference().kind() == irmind_domain::SourceKind::ToolResult
                {
                    self.metadata_entries.push(entry.clone());
                }
            }
            AuditEventKind::ParquetArtifactV3 => self.accept_artifact(entry)?,
            _ => {}
        }
        Ok(())
    }

    fn accept_cloudtrail_aggregate(&mut self, entry: &SignedEntry) -> Result<(), AppError> {
        let descriptor = irmind_app::cloudtrail_aggregate::CombinationDescriptor::decode(
            entry.payload.as_bytes(),
        )
        .map_err(|_| AppError::InvalidChain(entry.seq))?;
        if self
            .cloudtrail_evidence_head
            .is_none_or(|head| irmind_app::hex(&head) != descriptor.evidence_head)
            || entry.actor != irmind_domain::Actor::Analyst
            || entry.origin != "analyst"
            || entry.evidence.is_some()
        {
            return Err(AppError::InvalidChain(entry.seq));
        }
        self.cloudtrail_aggregates_local_only = true;
        Ok(())
    }

    fn accept_evtx_summary(&mut self, entry: &SignedEntry) -> Result<(), AppError> {
        if irmind_app::evtx_inactive::EvtxInactiveBatch::is_extension(&entry.payload) {
            return Ok(());
        }
        let invalid = || AppError::InvalidChain(entry.seq);
        let receipt =
            irmind_domain::EvtxIngestSummaryV1::decode(&entry.payload).map_err(|_| invalid())?;
        if receipt.retained_records == 0 {
            let hash = self
                .evtx_sources
                .get(&receipt.manifest)
                .ok_or_else(invalid)?;
            self.empty_source_hashes.insert(hash.clone());
        }
        Ok(())
    }

    fn accept_artifact(&mut self, entry: &SignedEntry) -> Result<(), AppError> {
        let invalid = || AppError::InvalidChain(entry.seq);
        let artifact = irmind_domain::ParquetArtifact::decode(entry.kind, &entry.payload)
            .map_err(|_| invalid())?;
        if artifact
            .source_hashes()
            .iter()
            .any(|hash| self.query_hashes.contains(hash.as_str()))
        {
            self.metadata_entries.push(entry.clone());
        }
        if entry.evidence.is_some()
            || !self.artifact_paths.insert(artifact.path().into())
            || artifact
                .source_hashes()
                .iter()
                .any(|hash| !self.source_hashes.contains(hash.as_str()))
        {
            return Err(invalid());
        }
        self.artifacts.insert(
            artifact.path().into(),
            super::artifact_frames::ArtifactFrame::from_artifact(&artifact),
        );
        self.artifact_sources.extend(
            artifact
                .source_hashes()
                .iter()
                .map(|hash| hash.as_str().to_owned()),
        );
        Ok(())
    }

    fn verify_catalog(
        &self,
        input: &mut File,
        case: &CaseId,
        start: u64,
        count: u64,
        cancel: &irmind_app::CancellationToken,
    ) -> Result<(), AppError> {
        if self
            .catalog
            .as_ref()
            .is_some_and(irmind_app::IngestionBatches::complete)
        {
            return Ok(());
        }
        let mut catalog = irmind_app::ArtifactCatalogBuilder::default();
        self.revisit_audit(input, case, start, count, cancel, |entry| {
            catalog.accept(&entry)
        })?;
        catalog.validate()
    }

    fn verify_seal(&self, id: &CaseId, header: &ExportHeader) -> Result<(), AppError> {
        let severity = Severity::parse(&header.severity).map_err(|_| AppError::InvalidChain(1))?;
        verify_case_metadata(
            &header.title,
            severity,
            &header.scope,
            &self.metadata_entries,
        )?;
        let last = self.last.as_ref().ok_or(AppError::InvalidChain(0))?;
        if last.kind != AuditEventKind::CaseSealed
            || last.actor != Actor::Analyst
            || last.seq != header.seal.seq
            || last.hash != header.seal.hash
            || last.public_key != header.seal.public_key
            || header.seal.analyst_key_fingerprint != hex(&sha256(&header.seal.public_key))
        {
            return Err(AppError::InvalidChain(last.seq));
        }
        self.verifier
            .verify(
                &header.seal.public_key,
                &seal_challenge(id, last.seq, &last.hash, &last.payload),
                &header.seal.sig,
            )
            .map_err(|_| AppError::InvalidChain(last.seq))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn oversized_export_is_rejected_before_parsing() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("synthetic-invalid-export");
        std::fs::write(&path, b"not an export").unwrap();
        let input = File::open(&path).unwrap();
        let mut observer = input.try_clone().unwrap();
        let error = verify_open_export(input, MAX_PACKAGE_FILE_BYTES + 1, None).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("export package exceeds size limit")
        );
        assert_eq!(observer.stream_position().unwrap(), 0);

        // The exact limit remains inclusive: reaching the parser is observable
        // through both its distinct error and the shared file cursor.
        let input = File::open(&path).unwrap();
        let mut observer = input.try_clone().unwrap();
        assert!(matches!(
            verify_open_export(input, MAX_PACKAGE_FILE_BYTES, None),
            Err(AppError::Fixed(irmind_app::FixedAppError::CaseFormat(
                irmind_app::case_format::CaseFormatError::InvalidExport
            )))
        ));
        assert!(observer.stream_position().unwrap() > 0);
        assert!(super::super::verify_export(&path).is_err());
    }

    #[test]
    fn v12_empty_archive_and_old_format_rejections_match_reviewed_vectors() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../docs/development/case-7-export-v11-vectors/wire.json"
        ))
        .unwrap();
        let archive = &vectors["case_and_export"];
        let current: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../docs/development/v08-implementation-vectors/wire.json"
        ))
        .unwrap();
        let current = &current["case_export"];
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("case.irmind");
        let verify = |sample: &serde_json::Value| {
            std::fs::write(&path, hex::decode(sample["hex"].as_str().unwrap()).unwrap()).unwrap();
            verify_current_export(&path, None)
        };
        let valid = verify(&current["empty_v12"]).unwrap();
        assert_eq!((valid.format_version, valid.entries), (12, 2));
        for version in 1..=10 {
            let error =
                verify(&archive["reject_legacy_magic_only"][version.to_string()]).unwrap_err();
            assert!(matches!(
                error,
                AppError::Fixed(irmind_app::FixedAppError::CaseFormat(
                    irmind_app::case_format::CaseFormatError::Export(found)
                )) if found == version
            ));
            assert!(
                error
                    .to_string()
                    .contains(irmind_app::case_format::FORMAT_GUIDE)
            );
        }
        let retired = verify(&archive["v11_empty_signed_case"]).unwrap_err();
        assert!(matches!(
            retired,
            AppError::Fixed(irmind_app::FixedAppError::CaseFormat(
                irmind_app::case_format::CaseFormatError::Export(11)
            ))
        ));
        assert!(retired.to_string().contains("IRMind v0.8.0-alpha.1"));
        for key in [
            "reject_missing_extension_count",
            "reject_unreferenced_hook_admission",
            "reject_unreferenced_mcp_admission",
        ] {
            assert!(verify(&current[key]).is_err(), "{key}");
        }
    }
}
