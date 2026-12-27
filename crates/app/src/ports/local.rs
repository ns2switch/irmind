use crate::{
    Actor, AppError, CancellationToken, Case, CaseId, CaseSeal, GraphQueryFilter, SignedEntry,
    SignedOperation, TimelineEvent,
};
use irmind_domain::{EvidenceHash, ParquetArtifact, SourceManifestV1};
use std::path::Path;
pub trait CaseLock: Send {}

pub trait Repository: Send + Sync {
    /// Parallel checks of independent signatures use the local worker budget.
    fn custody_worker_limit(&self) -> usize {
        1
    }

    fn lock_case(&self, id: &CaseId) -> Result<Box<dyn CaseLock>, AppError>;
    fn get_case(&self, id: &CaseId) -> Result<Case, AppError>;
    fn list_cases(&self) -> Result<Vec<Case>, AppError>;
    fn write_seal_file(&self, id: &CaseId, seal: &CaseSeal) -> Result<(), AppError>;
    fn case_seal(&self, id: &CaseId) -> Result<Option<CaseSeal>, AppError>;
}

/// Maximum source size eligible for the whole-evidence reader.
pub const MAX_COPIED_EVIDENCE_BYTES: u64 = 50_000_000;

/// A case prefix the engine verified while holding the case lock.
pub struct VerifiedIndexedCase<'a> {
    pub(crate) id: &'a CaseId,
    pub(crate) entries: &'a [SignedEntry],
    pub(crate) operation_head: Option<(u64, [u8; 32])>,
}

impl VerifiedIndexedCase<'_> {
    pub fn id(&self) -> &CaseId {
        self.id
    }

    pub fn entries(&self) -> &[SignedEntry] {
        self.entries
    }

    pub fn operation_head(&self) -> Option<(u64, [u8; 32])> {
        self.operation_head
    }
}

pub trait EvidenceStore: Send + Sync {
    fn put_evidence(&self, id: &CaseId, hash: &str, bytes: &[u8]) -> Result<(), AppError>;
    fn get_evidence(&self, id: &CaseId, hash: &str) -> Result<Vec<u8>, AppError>;
    fn evidence_hashes(&self, id: &CaseId) -> Result<Vec<String>, AppError>;
    fn search_evidence(
        &self,
        id: &CaseId,
        query: &str,
        limit: usize,
    ) -> Result<Vec<String>, AppError>;
}

pub trait EvidenceGraph: Send + Sync {
    fn assemble_cloudtrail_aggregate(
        &self,
        _case: &VerifiedIndexedCase<'_>,
        _previous: Option<crate::cloudtrail_aggregate::Descriptor>,
        _cancel: &CancellationToken,
    ) -> Result<crate::cloudtrail_aggregate::Descriptor, AppError> {
        Err(AppError::Policy(
            "CloudTrail writer projections are unavailable".into(),
        ))
    }
    fn begin_cloudtrail_partials(&self, _id: &CaseId) -> bool {
        false
    }
    fn cloudtrail_partials_active(&self, _id: &CaseId) -> bool {
        false
    }
    fn discard_cloudtrail_partials(&self, _id: &CaseId) {}

    fn materialize_cloudtrail_aggregate(
        &self,
        _case: &VerifiedIndexedCase<'_>,
        _interval: crate::cloudtrail_aggregate::Interval,
        _guard: &dyn ContentGuard,
        _cancel: &CancellationToken,
    ) -> Result<crate::cloudtrail_aggregate::Descriptor, AppError> {
        Err(AppError::Policy(
            "CloudTrail aggregate storage is unavailable".into(),
        ))
    }
    fn read_cloudtrail_aggregate(
        &self,
        _case: &VerifiedIndexedCase<'_>,
        _descriptor: crate::cloudtrail_aggregate::Descriptor,
        _query: crate::cloudtrail_aggregate::CombinationQuery<'_>,
        _cancel: &CancellationToken,
    ) -> Result<crate::cloudtrail_aggregate::HourlyAggregate, AppError> {
        Err(AppError::Policy(
            "CloudTrail aggregate storage is unavailable".into(),
        ))
    }
    fn check_cloudtrail_aggregate(
        &self,
        _id: &CaseId,
        _descriptor: &crate::cloudtrail_aggregate::Descriptor,
    ) -> Result<(), AppError> {
        Err(AppError::Policy(
            "CloudTrail aggregate storage is unavailable".into(),
        ))
    }
    fn bind_cloudtrail_aggregate_inventory(
        &self,
        _case: &VerifiedIndexedCase<'_>,
        _descriptor: &mut crate::cloudtrail_aggregate::Descriptor,
    ) -> Result<(), AppError> {
        Ok(())
    }

    fn verify_cloudtrail_aggregate(
        &self,
        _case: &VerifiedIndexedCase<'_>,
        _descriptor: &crate::cloudtrail_aggregate::Descriptor,
        _guard: &dyn ContentGuard,
        _cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        Err(AppError::Policy(
            "CloudTrail aggregate verification is unavailable".into(),
        ))
    }

    fn graph_version(&self) -> &'static str;
    fn graph_summary(&self, id: &CaseId) -> Result<String, AppError>;
    /// Initial model context can use a partial timeline with a coverage notice.
    fn initial_timeline(
        &self,
        id: &CaseId,
        limit: usize,
    ) -> Result<(Option<Vec<TimelineEvent>>, Option<String>), AppError> {
        self.timeline(id, limit).map(|events| (Some(events), None))
    }
    /// The initial summary can use authenticated metadata when scanning is too costly.
    fn initial_graph_summary(&self, id: &CaseId) -> Result<String, AppError> {
        self.graph_summary(id)
    }
    fn timeline(&self, id: &CaseId, limit: usize) -> Result<Vec<TimelineEvent>, AppError> {
        self.timeline_filtered(id, &GraphQueryFilter::default(), limit)
    }
    fn timeline_filtered(
        &self,
        id: &CaseId,
        filter: &GraphQueryFilter,
        limit: usize,
    ) -> Result<Vec<TimelineEvent>, AppError>;
    fn entity_lookup(&self, id: &CaseId, kind: &str, value: &str) -> Result<String, AppError> {
        self.entity_lookup_filtered(id, &GraphQueryFilter::default(), kind, value)
    }
    fn timeline_filtered_cancelable(
        &self,
        id: &CaseId,
        filter: &GraphQueryFilter,
        limit: usize,
        cancel: &CancellationToken,
    ) -> Result<Vec<TimelineEvent>, AppError> {
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        let result = self.timeline_filtered(id, filter, limit)?;
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        Ok(result)
    }
    fn entity_lookup_filtered(
        &self,
        id: &CaseId,
        filter: &GraphQueryFilter,
        kind: &str,
        value: &str,
    ) -> Result<String, AppError>;
    fn neighbors(
        &self,
        id: &CaseId,
        kind: &str,
        value: &str,
        limit: usize,
    ) -> Result<String, AppError> {
        self.neighbors_filtered(id, &GraphQueryFilter::default(), kind, value, limit)
    }
    fn neighbors_filtered(
        &self,
        id: &CaseId,
        filter: &GraphQueryFilter,
        kind: &str,
        value: &str,
        limit: usize,
    ) -> Result<String, AppError>;
    fn entity_timeline(
        &self,
        id: &CaseId,
        kind: &str,
        value: &str,
        limit: usize,
    ) -> Result<String, AppError> {
        self.entity_timeline_filtered(id, &GraphQueryFilter::default(), kind, value, limit)
    }
    fn entity_timeline_filtered(
        &self,
        id: &CaseId,
        filter: &GraphQueryFilter,
        kind: &str,
        value: &str,
        limit: usize,
    ) -> Result<String, AppError>;
    fn graph_path(
        &self,
        id: &CaseId,
        from: (&str, &str),
        to: (&str, &str),
    ) -> Result<String, AppError> {
        self.graph_path_filtered(id, &GraphQueryFilter::default(), from, to)
    }
    fn graph_path_filtered(
        &self,
        id: &CaseId,
        filter: &GraphQueryFilter,
        from: (&str, &str),
        to: (&str, &str),
    ) -> Result<String, AppError>;
    fn text_search(&self, id: &CaseId, query: &str, limit: usize) -> Result<String, AppError> {
        self.text_search_filtered(id, &GraphQueryFilter::default(), query, limit)
    }
    fn text_search_filtered(
        &self,
        id: &CaseId,
        filter: &GraphQueryFilter,
        query: &str,
        limit: usize,
    ) -> Result<String, AppError>;
    fn raw_record(&self, id: &CaseId, hash: &str, index: usize) -> Result<String, AppError>;
    fn query_indexed_events(
        &self,
        _id: &CaseId,
        _query: &crate::event_query::EventQuery,
        _context: crate::event_query::EventReadContext<'_>,
        _cancel: &crate::CancellationToken,
    ) -> Result<crate::event_query::EventQueryAnswer, AppError> {
        let mut answer = crate::event_query::EventQueryAnswer::default();
        answer
            .reasons
            .insert(crate::event_query::EventQueryLimit::IndexIncomplete);
        Ok(answer)
    }

    fn query_indexed_evtx(
        &self,
        _id: &CaseId,
        _query: &irmind_domain::EvtxQuery,
        _cancel: &CancellationToken,
    ) -> Result<crate::EvtxQueryAnswer, AppError> {
        Ok(crate::EvtxQueryAnswer {
            status: crate::EvtxQueryStatus::Unavailable,
            ..crate::EvtxQueryAnswer::default()
        })
    }
    fn query_guarded_indexed_evtx(
        &self,
        id: &CaseId,
        query: &irmind_domain::EvtxQuery,
        _identity: Option<&str>,
        cancel: &crate::CancellationToken,
    ) -> Result<crate::EvtxQueryAnswer, AppError> {
        self.query_indexed_evtx(id, query, cancel)
    }

    /// Resolve evidence for a registered claim against an authenticated indexed row.
    fn indexed_citation_record(
        &self,
        _id: &CaseId,
        _source: &EvidenceHash,
        _index: u64,
        _deadline: std::time::Instant,
        _cancel: &CancellationToken,
    ) -> Result<Option<crate::CitationEvidence>, AppError> {
        Ok(None)
    }
    fn raw_record_from_verified_case(
        &self,
        case: &VerifiedIndexedCase<'_>,
        hash: &EvidenceHash,
        index: usize,
    ) -> Result<String, AppError> {
        self.raw_record(case.id(), hash.as_str(), index)
    }
}

pub enum CaseMutation {
    None,
    Create(Case),
    Scope { id: CaseId, new_scope: String },
    Seal { id: CaseId, seal: CaseSeal },
}

pub trait AuditLog: Send + Sync {
    /// Compare the local witness under the case lease after full verification.
    fn observe_verified_head(
        &self,
        _id: &CaseId,
        _head: crate::case_head::CaseHead,
    ) -> Result<Option<crate::case_head::CaseHeadObservation>, AppError> {
        Ok(None)
    }
    /// Check an authenticated prefix without enrolling it or promoting an intent.
    fn check_existing_head(
        &self,
        _id: &CaseId,
        _head: crate::case_head::CaseHead,
    ) -> Result<(), AppError> {
        Ok(())
    }
    fn last_entry(&self, id: &CaseId) -> Result<Option<SignedEntry>, AppError>;
    fn transact(&self, entry: &SignedEntry, mutation: CaseMutation) -> Result<(), AppError>;
    /// Append every signed entry in one durable transaction, or none of them.
    fn append_batch(&self, entries: &[SignedEntry]) -> Result<(), AppError>;
    /// Admit the dispatch against installation-wide quotas and append the signed
    /// case batch. The caller must obtain this commitment before requesting a lease.
    fn append_source_query_dispatch(
        &self,
        _dispatch: &crate::source_queries::SourceQueryDispatch<'_>,
    ) -> Result<(), AppError> {
        Err(crate::source_queries::SourceQueryError::Unavailable.into())
    }
    /// Append-only events use the same transaction path without a case-state mutation.
    fn append(&self, entry: &SignedEntry) -> Result<(), AppError> {
        self.transact(entry, CaseMutation::None)
    }
    fn entries(&self, id: &CaseId) -> Result<Vec<SignedEntry>, AppError>;
    /// Ordered view for a bounded verification pass. The visitor must not
    /// perform storage I/O through the same audit cursor.
    fn visit_audit_prefix(
        &self,
        _id: &CaseId,
        _visitor: &mut dyn FnMut(SignedEntry) -> Result<(), AppError>,
    ) -> Result<usize, AppError> {
        Err(AppError::Policy("bounded audit cursor unavailable".into()))
    }
    /// Optional cursor for workspace opening. Its kind predicate is only an
    /// eligibility hint. None selects full verification without trusting it.
    fn visit_workspace_entries(
        &self,
        _id: &CaseId,
        _accepts_kind: &dyn Fn(irmind_domain::AuditEventKind) -> bool,
        _visitor: &mut dyn FnMut(SignedEntry) -> Result<(), AppError>,
    ) -> Result<Option<usize>, AppError> {
        Ok(None)
    }
    fn last_operation(&self, id: &CaseId) -> Result<Option<SignedOperation>, AppError>;
    fn append_operation(&self, entry: &SignedOperation) -> Result<(), AppError>;
    fn operations(&self, id: &CaseId) -> Result<Vec<SignedOperation>, AppError>;
    /// Visit the operational chain in sequence order using one read snapshot.
    fn visit_operations(
        &self,
        id: &CaseId,
        visitor: &mut dyn FnMut(SignedOperation) -> Result<(), AppError>,
    ) -> Result<(), AppError> {
        for entry in self.operations(id)? {
            visitor(entry)?;
        }
        Ok(())
    }
    fn lock_global_operations(&self) -> Result<Box<dyn CaseLock>, AppError>;
    fn global_operations(&self) -> Result<Vec<SignedOperation>, AppError>;
    fn append_global_operation(&self, entry: &SignedOperation) -> Result<(), AppError>;
}

/// Borrowed identity; catalogs own their keys while native parsers keep static names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ParserIdentity<'a> {
    pub name: &'a str,
    pub version: &'a str,
}

/// Scheduling capability; it grants no permissions or extra resources.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceParallelism {
    Concurrent,
    Serial,
}

/// Selection and provenance metadata retained by the local custody API.
/// `SourceDecoder` is the only execution route for evidence-file decoding.
pub trait StreamingEventParser: Send + Sync {
    /// Logical provenance when a private local spool supplies the bytes.
    fn logical_source<'a>(&'a self, source: &'a str) -> &'a str {
        source
    }
    fn source_parallelism(&self, _source: &str) -> Result<SourceParallelism, AppError> {
        Ok(SourceParallelism::Concurrent)
    }
    fn streaming_version(&self) -> &'static str;
    fn parser_name(&self) -> &'static str;
    fn identity(&self) -> ParserIdentity<'_> {
        ParserIdentity {
            name: self.parser_name(),
            version: self.streaming_version(),
        }
    }
    fn identity_for_source(&self, source: &str) -> Result<ParserIdentity<'_>, AppError> {
        Ok(ParserIdentity {
            name: self.identity().name,
            version: self.version_for_source(source)?,
        })
    }
    fn cluster_context(&self) -> Option<&crate::SourceClusterContext> {
        None
    }
    fn timestamp_context(&self) -> Option<&str> {
        None
    }
    fn prefers_local_file(&self, _source: &str, _sample: &[u8]) -> bool {
        false
    }
    fn version_for_source(&self, _source: &str) -> Result<&'static str, AppError> {
        Ok(self.streaming_version())
    }
}

#[derive(Clone)]
pub struct ParseReport {
    pub accepted: usize,
    pub rejected: u64,
    pub samples: Vec<String>,
    /// Present only for a fully validated EVTX decoder completion.
    pub evtx: Option<EvtxDecodeSummary>,
}

#[derive(Clone, Debug)]
pub struct EvtxDecodeSummary {
    pub counts: irmind_domain::EvtxRecoveryCounts,
    pub inactive: Vec<crate::evtx_inactive::EvtxInactiveRange>,
}

/// Confidence is intentionally bounded and independent of parser-specific
/// heuristics. File names may raise a candidate, but not prove the format.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct ParserConfidence(u8);

impl ParserConfidence {
    pub fn new(value: u8) -> Result<Self, AppError> {
        if value > 100 {
            return Err(AppError::Policy("parser confidence exceeds 100".into()));
        }
        Ok(Self(value))
    }

    #[must_use]
    pub fn value(self) -> u8 {
        self.0
    }

    #[must_use]
    pub fn is_high(self) -> bool {
        self.0 >= 80
    }
}

/// Format-specific, bounded evidence decoder. `detect` receives at most 64 KiB
/// from the caller and must remain pure and cheap.
pub trait LogParser: StreamingEventParser {
    /// Expose a structured view of an authenticated indexed text record for
    /// this exact parser version, without opening original evidence.
    fn indexed_event_fields(&self, _raw: &str) -> Option<crate::source_mapping::SourceValue> {
        None
    }

    /// Identify a known non-event document from the bounded format sample.
    fn non_event_source(
        &self,
        _source_name: &str,
        _sample: &[u8],
    ) -> Option<crate::modules::NonEventSource> {
        None
    }

    fn cluster_context_requirement(
        &self,
        _source_name: &str,
        _sample: &[u8],
    ) -> Result<Option<crate::ParserClusterRequirement>, AppError> {
        Ok(None)
    }
    fn with_cluster_context(
        &self,
        _context: &crate::SourceClusterContext,
    ) -> Result<std::sync::Arc<dyn LogParser>, AppError> {
        Err(AppError::ParserClusterUnsupported)
    }
    fn time_context_requirement(
        &self,
        _source_name: &str,
        _sample: &[u8],
    ) -> Result<Option<crate::ParserTimeRequirement>, AppError> {
        Ok(None)
    }
    fn with_time_context(
        &self,
        _context: &crate::ParserTimeContext,
    ) -> Result<std::sync::Arc<dyn LogParser>, AppError> {
        Err(AppError::ParserTimeUnsupported)
    }
    fn description(&self) -> &str {
        self.parser_name()
    }
    fn detect(&self, source_name: &str, sample: &[u8]) -> Option<ParserConfidence>;
}

/// The local adapter owns all paths and derived files. The application signs
/// the returned manifests before any derived file is exposed to model tools.
pub trait LargeCaseStore: Send + Sync {
    fn commit_report_proofs(
        &self,
        _case: &CaseId,
        _proofs: &[(crate::v10_proofs::V10ProofDescriptor, &[u8])],
        _entry: &crate::SignedEntry,
        _cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        Err(AppError::Policy(
            "Signed report storage is unavailable".into(),
        ))
    }

    fn read_report_proof(
        &self,
        _case: &CaseId,
        _kind: u8,
        _digest: [u8; 32],
        _cancel: &CancellationToken,
    ) -> Result<Vec<u8>, AppError> {
        Err(AppError::Policy(
            "Signed report storage is unavailable".into(),
        ))
    }

    fn read_sigma_proof(
        &self,
        _case: &CaseId,
        _kind: u8,
        _digest: [u8; 32],
        _cancel: &CancellationToken,
    ) -> Result<crate::v10_proofs::SigmaProofRead, AppError> {
        Err(AppError::Policy(
            "Sigma proof storage is unavailable".into(),
        ))
    }

    fn verify_sigma_executions(
        &self,
        _case: &CaseId,
        _entries: &[crate::SignedEntry],
        _analyst_key: &[u8],
        _cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        Err(AppError::Policy(
            "Sigma execution verification is unavailable".into(),
        ))
    }

    fn verify_report_row(
        &self,
        _case: &CaseId,
        _artifact: &ParquetArtifact,
        _row: crate::v10_proofs::V10RowReference,
        _cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        Err(AppError::Policy(
            "Signed report row verification is unavailable".into(),
        ))
    }

    fn prepare_mapped_ingest(
        &self,
        _request: crate::MappedIngestRequest<'_>,
        _cancel: &CancellationToken,
    ) -> Result<Option<Box<dyn crate::PreparedMappedIngest>>, AppError> {
        Ok(None)
    }

    /// Prepare a bounded prefix of the pending local groups. Only the caller
    /// can publish it, one group at a time in canonical order.
    fn prepare_mapped_window(
        &self,
        _request: crate::MappedIngestRequest<'_>,
        _cancel: &CancellationToken,
    ) -> Result<crate::mapped_ingest::PreparedMappedWindow, AppError> {
        Ok(std::collections::VecDeque::new())
    }

    /// Prepares one authenticated query capture with its mapped artifacts.
    fn prepare_source_query_capture(
        &self,
        _request: &crate::MappedIngestRequest<'_>,
        _capture: &crate::source_queries::SourceQueryResultV1,
        _cancel: &CancellationToken,
    ) -> Result<Box<dyn crate::PreparedMappedIngest>, AppError> {
        Err(crate::source_queries::SourceQueryError::Unavailable.into())
    }

    /// Opens a retained capture by its signed digest and length.
    fn open_source_query_capture(
        &self,
        _case: &CaseId,
        _hash: &irmind_domain::EvidenceHash,
        _bytes: u64,
        _cancel: &CancellationToken,
    ) -> Result<Box<dyn std::io::Read + Send>, AppError> {
        Err(crate::source_queries::SourceQueryError::Unavailable.into())
    }

    /// Creates a private, automatically removed object spool under this case's
    /// data directory. Implementations check available space before creating it.
    fn create_object_spool(
        &self,
        _case_id: &CaseId,
        _expected_bytes: u64,
    ) -> Result<tempfile::NamedTempFile, AppError> {
        Err(AppError::Policy("case spool is unavailable".into()))
    }

    /// Removes orphaned case files after verification, under the case lock.
    fn clean_orphan_spools(&self, _case_id: &CaseId) -> Result<usize, AppError> {
        Ok(0)
    }

    fn compact_artifacts(
        &self,
        case_id: &CaseId,
        sources: &[ParquetArtifact],
        cancel: &CancellationToken,
    ) -> Result<ParquetArtifact, AppError>;

    fn verify_local_source(
        &self,
        source_root: &Path,
        manifest: &SourceManifestV1,
        cancel: &CancellationToken,
    ) -> Result<(), AppError>;

    fn verify_copied_source(
        &self,
        case_id: &CaseId,
        manifest: &SourceManifestV1,
        cancel: &CancellationToken,
    ) -> Result<(), AppError>;

    fn verify_artifact(
        &self,
        case_id: &CaseId,
        artifact: &ParquetArtifact,
        cancel: &CancellationToken,
    ) -> Result<(), AppError>;

    fn rebuild_compare(
        &self,
        case_id: &CaseId,
        source_root: &Path,
        sources: &[SourceManifestV1],
        artifacts: &[ParquetArtifact],
        context: (&dyn StreamingEventParser, &dyn ContentGuard),
        cancel: &CancellationToken,
    ) -> Result<usize, AppError>;
}

pub trait Signer: Send + Sync {
    fn actor(&self) -> Actor;
    fn public_key(&self) -> Vec<u8>;
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, AppError>;
}

pub trait Verifier: Send + Sync {
    fn trusted_public_key(&self, actor: &Actor) -> Result<Vec<u8>, AppError>;
    fn verify(&self, public_key: &[u8], message: &[u8], sig: &[u8]) -> Result<(), AppError>;
}

pub trait ExportVerifier: Send + Sync {
    fn verify_export(
        &self,
        path: &Path,
        expected_key: Option<&str>,
    ) -> Result<(String, usize), AppError>;

    fn verify_export_details(
        &self,
        path: &Path,
        expected_key: Option<&str>,
    ) -> Result<ExportVerification, AppError> {
        let (analyst_key_fingerprint, entries) = self.verify_export(path, expected_key)?;
        Ok(ExportVerification {
            analyst_key_fingerprint,
            entries,
            format_version: crate::case_format::EXPORT_VERSION,
            source_manifests: 0,
            source_bytes_verified: 0,
            source_bytes_unavailable: 0,
            source_query_limits: Vec::new(),
            cloudtrail_aggregates_local_only: false,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExportVerification {
    pub analyst_key_fingerprint: String,
    pub entries: usize,
    pub format_version: u32,
    pub source_manifests: usize,
    pub source_bytes_verified: usize,
    pub source_bytes_unavailable: usize,
    pub source_query_limits: Vec<crate::source_queries::SourceQueryLimitNotice>,
    pub cloudtrail_aggregates_local_only: bool,
}

pub trait LargeCaseExporter: Send + Sync {
    fn export_case(
        &self,
        _id: &CaseId,
        _path: &Path,
        _source_root: Option<&Path>,
        _include_originals: bool,
        _cancel: &CancellationToken,
    ) -> Result<String, AppError> {
        Err(AppError::Policy("export is unavailable".into()))
    }
}

/// Writes a sealed case package to a new local path. The application verifies
/// the signed case before invoking this port. Implementations must never
/// overwrite an existing path and must remove incomplete output on error.
pub trait CaseExporter: Send + Sync {
    fn export_case(
        &self,
        id: &CaseId,
        path: &Path,
        cancel: &CancellationToken,
    ) -> Result<String, AppError>;
}

pub trait Clock: Send + Sync {
    fn now(&self) -> Result<u64, AppError>;
}

pub struct Screened {
    pub text: String,
    pub detections: Vec<String>,
}

/// Schema obtained from the authenticated source inventory, never from row text.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum GuardRecordSchema {
    Generic,
    Evtx,
    EvtxSourceProjection,
    CloudTrail,
}

pub trait ContentGuard: Send + Sync {
    fn fingerprint(&self) -> String;
    /// Identify an exact evidence screening policy for authenticated pruning.
    /// A guard that cannot identify its configuration must leave pruning disabled.
    fn native_index_identity(&self) -> Option<String> {
        None
    }

    /// Screen a single native key under the exact evidence schema and field path.
    /// This does not authorise presentation of its containing record.
    fn native_index_key_visible(
        &self,
        schema: GuardRecordSchema,
        path: &str,
        key: &str,
        number: bool,
    ) -> bool {
        crate::mapped_ingest::native_guard::screen_key(self, schema, path, key, number)
    }

    fn self_test(&self) -> Result<(), AppError>;
    fn screen(&self, input: &str) -> Result<Screened, AppError>;

    fn provision_new_case(&self, _case: &CaseId) -> Result<(), AppError> {
        Ok(())
    }

    /// Protect identifiers before signing an investigation prompt for a case
    /// with authenticated `CloudTrail` sources.
    fn protect_cloudtrail_prompt<'a>(&self, input: &'a str) -> std::borrow::Cow<'a, str> {
        std::borrow::Cow::Borrowed(input)
    }

    /// Scope a presentation to an authenticated case after admission.
    fn case_evidence_guard(&self, _case: &CaseId) -> Option<Box<dyn ContentGuard + '_>> {
        None
    }

    /// Screen a complete response before the analyst sees it.
    fn screen_model_response(&self, input: &str) -> Result<Screened, AppError> {
        self.screen(input)
    }

    /// Call only for the complete structured text of a verified evidence row.
    fn screen_structured_record(&self, input: &str) -> Result<Screened, AppError> {
        self.screen(input)
    }

    fn screen_evidence_record(
        &self,
        input: &str,
        _schema: GuardRecordSchema,
    ) -> Result<Screened, AppError> {
        self.screen_structured_record(input)
    }
}

pub fn startup_check(guard: &dyn ContentGuard) -> Result<(), AppError> {
    guard.self_test()
}
