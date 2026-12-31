use crate::{
    AppError, AuditLog, CaseId, EvidenceGraph, LocalStore, Repository, TimelineEvent, storage,
};
use irmind_app::{CancellationToken, VerifiedIndexedCase};
use irmind_domain::{CaseScope, EvidenceHash, GraphQueryFilter, ParquetArtifact};

pub(crate) struct CloudTrailInventory {
    pub(crate) case: CaseId,
    pub(crate) head: String,
    pub(crate) files: std::collections::BTreeSet<String>,
    pub(crate) originals: std::collections::BTreeSet<String>,
}

pub(crate) struct QueryCatalog {
    pub(crate) native_keys_admitted: bool,
    pub(crate) artifacts: Vec<ParquetArtifact>,
    record_limits: std::collections::BTreeMap<EvidenceHash, u64>,
    pub(crate) empty_evtx_sources: std::collections::BTreeSet<EvidenceHash>,
    pub(crate) source_decoders: std::collections::BTreeMap<EvidenceHash, Option<(String, String)>>,
    pub(crate) evtx_sources: std::collections::BTreeSet<EvidenceHash>,
    pub(crate) source_names: std::collections::BTreeMap<String, String>,
}
impl QueryCatalog {
    #[cfg(test)]
    pub(crate) fn for_evtx_test(
        artifacts: Vec<ParquetArtifact>,
        record_limits: std::collections::BTreeMap<EvidenceHash, u64>,
    ) -> Self {
        Self {
            native_keys_admitted: false,
            artifacts,
            evtx_sources: record_limits.keys().cloned().collect(),
            record_limits,
            empty_evtx_sources: std::collections::BTreeSet::new(),
            source_decoders: std::collections::BTreeMap::new(),
            source_names: std::collections::BTreeMap::new(),
        }
    }

    pub(crate) fn contains_record_ordinal(&self, hash: &EvidenceHash, index: u64) -> bool {
        self.record_limits
            .get(hash)
            .is_some_and(|limit| index < *limit)
    }
}
impl std::ops::Deref for QueryCatalog {
    type Target = [ParquetArtifact];
    fn deref(&self) -> &Self::Target {
        &self.artifacts
    }
}
mod catalog;
pub(crate) use catalog::CachedCatalog;

impl EvidenceGraph for LocalStore {
    fn assemble_cloudtrail_aggregate(
        &self,
        case: &VerifiedIndexedCase<'_>,
        previous: Option<irmind_app::cloudtrail_aggregate::Descriptor>,
        cancel: &CancellationToken,
    ) -> Result<irmind_app::cloudtrail_aggregate::Descriptor, AppError> {
        self.assemble_captured_cloudtrail(case, previous, cancel)
    }

    fn begin_cloudtrail_partials(&self, id: &CaseId) -> bool {
        self.parquet.begin_cloudtrail_partials(id).unwrap_or(false)
    }

    fn cloudtrail_partials_active(&self, id: &CaseId) -> bool {
        self.parquet.cloudtrail_partials_active(id)
    }

    fn discard_cloudtrail_partials(&self, id: &CaseId) {
        self.parquet.discard_cloudtrail_partials(id);
    }

    fn materialize_cloudtrail_aggregate(
        &self,
        case: &VerifiedIndexedCase<'_>,
        interval: irmind_app::cloudtrail_aggregate::Interval,
        guard: &dyn irmind_app::ContentGuard,
        cancel: &CancellationToken,
    ) -> Result<irmind_app::cloudtrail_aggregate::Descriptor, AppError> {
        self.materialize_cloudtrail_for_engine(case, interval, guard, cancel)
    }

    fn read_cloudtrail_aggregate(
        &self,
        case: &VerifiedIndexedCase<'_>,
        descriptor: irmind_app::cloudtrail_aggregate::Descriptor,
        query: irmind_app::cloudtrail_aggregate::CombinationQuery<'_>,
        cancel: &CancellationToken,
    ) -> Result<irmind_app::cloudtrail_aggregate::HourlyAggregate, AppError> {
        self.read_registered_cloudtrail_aggregate(case, descriptor, query, cancel)
    }

    fn check_cloudtrail_aggregate(
        &self,
        id: &CaseId,
        descriptor: &irmind_app::cloudtrail_aggregate::Descriptor,
    ) -> Result<(), AppError> {
        self.check_cloudtrail_aggregate_file(id, descriptor)
    }

    fn bind_cloudtrail_aggregate_inventory(
        &self,
        case: &VerifiedIndexedCase<'_>,
        descriptor: &mut irmind_app::cloudtrail_aggregate::Descriptor,
    ) -> Result<(), AppError> {
        self.bind_cloudtrail_query_inventory(case, descriptor)
    }

    fn verify_cloudtrail_aggregate(
        &self,
        case: &VerifiedIndexedCase<'_>,
        descriptor: &irmind_app::cloudtrail_aggregate::Descriptor,
        guard: &dyn irmind_app::ContentGuard,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        self.verify_cloudtrail_for_engine(case, descriptor, guard, cancel)
    }

    fn graph_version(&self) -> &'static str {
        "parquet-graph-v1"
    }

    fn graph_summary(&self, id: &CaseId) -> Result<String, AppError> {
        let artifacts = self.query_artifacts(id, &GraphQueryFilter::default())?;
        self.parquet
            .queries(&artifacts.source_names)
            .summary_native(id, &artifacts, &CancellationToken::new())
    }

    fn initial_graph_summary(&self, id: &CaseId) -> Result<String, AppError> {
        let artifacts = self.query_artifacts(id, &GraphQueryFilter::default())?;
        let inventory = InitialEventInventory::read(&artifacts);
        Ok(inventory.catalog_summary())
    }

    fn initial_timeline(
        &self,
        id: &CaseId,
        limit: usize,
    ) -> Result<(Option<Vec<TimelineEvent>>, Option<String>), AppError> {
        let filter = GraphQueryFilter::default();
        let mut artifacts = self.query_artifacts(id, &filter)?;
        let inventory = InitialEventInventory::read(&artifacts);
        if inventory.use_catalog_preview() {
            if inventory.evtx_files == 0 {
                return Ok((None, None));
            }
            let notice = format!(
                "Initial timeline is limited to indexed EVTX. {}",
                inventory.catalog_summary()
            );
            artifacts.artifacts.retain(is_evtx_event_artifact);
            let timeline = self
                .parquet
                .queries(&artifacts.source_names)
                .timeline_native(id, &artifacts, &filter, limit, &CancellationToken::new())?;
            return Ok((Some(timeline), Some(notice)));
        }
        let timeline = self
            .parquet
            .queries(&artifacts.source_names)
            .timeline_native(id, &artifacts, &filter, limit, &CancellationToken::new())?;
        Ok((Some(timeline), None))
    }

    fn timeline_filtered(
        &self,
        id: &CaseId,
        filter: &GraphQueryFilter,
        limit: usize,
    ) -> Result<Vec<TimelineEvent>, AppError> {
        self.timeline_filtered_cancelable(id, filter, limit, &CancellationToken::new())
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
        let artifacts = self.query_artifacts(id, filter)?;
        self.parquet
            .queries(&artifacts.source_names)
            .timeline_native(id, &artifacts, filter, limit, cancel)
    }

    fn entity_lookup_filtered(
        &self,
        id: &CaseId,
        filter: &GraphQueryFilter,
        kind: &str,
        value: &str,
    ) -> Result<String, AppError> {
        self.check_entity_query(id, kind, value, 1)?;
        let artifacts = self.query_artifacts(id, filter)?;
        self.parquet
            .queries(&artifacts.source_names)
            .entity_native(
                id,
                &artifacts,
                filter,
                kind,
                value,
                &CancellationToken::new(),
            )
            .map(|output| with_coverage(filter, output))
    }

    fn neighbors_filtered(
        &self,
        id: &CaseId,
        filter: &GraphQueryFilter,
        kind: &str,
        value: &str,
        limit: usize,
    ) -> Result<String, AppError> {
        self.check_entity_query(id, kind, value, limit)?;
        let artifacts = self.query_artifacts(id, filter)?;
        self.parquet
            .queries(&artifacts.source_names)
            .neighbors_native(
                id,
                &artifacts,
                filter,
                (kind, value),
                limit,
                &CancellationToken::new(),
            )
            .map(|output| with_coverage(filter, output))
    }

    fn entity_timeline_filtered(
        &self,
        id: &CaseId,
        filter: &GraphQueryFilter,
        kind: &str,
        value: &str,
        limit: usize,
    ) -> Result<String, AppError> {
        self.check_entity_query(id, kind, value, limit)?;
        let artifacts = self.query_artifacts(id, filter)?;
        self.parquet
            .queries(&artifacts.source_names)
            .entity_timeline_native(
                id,
                &artifacts,
                filter,
                (kind, value),
                limit,
                &CancellationToken::new(),
            )
            .map(|output| with_coverage(filter, output))
    }

    fn graph_path_filtered(
        &self,
        id: &CaseId,
        filter: &GraphQueryFilter,
        from: (&str, &str),
        to: (&str, &str),
    ) -> Result<String, AppError> {
        self.check_entity_query(id, from.0, from.1, 1)?;
        self.check_entity_query(id, to.0, to.1, 1)?;
        let artifacts = self.query_artifacts(id, filter)?;
        self.parquet
            .queries(&artifacts.source_names)
            .path_native(id, &artifacts, filter, from, to, &CancellationToken::new())
            .map(|output| with_coverage(filter, output))
    }

    fn text_search_filtered(
        &self,
        id: &CaseId,
        filter: &GraphQueryFilter,
        query: &str,
        limit: usize,
    ) -> Result<String, AppError> {
        self.get_case(id)?;
        if query.trim().is_empty() || query.len() > 128 || !(1..=20).contains(&limit) {
            return Err(AppError::Fixed(irmind_app::FixedAppError::AdapterPolicy(
                irmind_app::AdapterPolicyError::InvalidTextSearchArguments,
            )));
        }
        let artifacts = self.query_artifacts(id, filter)?;
        self.parquet
            .queries(&artifacts.source_names)
            .search_native(
                id,
                &artifacts,
                filter,
                query,
                limit,
                &CancellationToken::new(),
            )
            .map(|output| with_coverage(filter, output))
    }

    fn raw_record(&self, id: &CaseId, hash: &str, index: usize) -> Result<String, AppError> {
        self.get_case(id)?;
        let invalid = || {
            irmind_app::FixedAppError::AdapterPolicy(
                irmind_app::AdapterPolicyError::InvalidRawRecordPointer,
            )
        };
        if hash.len() != 64 {
            return Err(invalid().into());
        }
        let hash = EvidenceHash::parse(&hash.to_ascii_lowercase()).map_err(|_| invalid())?;
        let catalog = self.query_catalog(id)?;
        self.raw_record_in_catalog(id, &catalog, &hash, index)
    }

    fn raw_record_from_verified_case(
        &self,
        case: &VerifiedIndexedCase<'_>,
        hash: &EvidenceHash,
        index: usize,
    ) -> Result<String, AppError> {
        let catalog = self.query_catalog_from_verified_case(case)?;
        self.raw_record_in_catalog(case.id(), &catalog, hash, index)
    }
    fn indexed_citation_record(
        &self,
        id: &CaseId,
        source: &EvidenceHash,
        index: u64,
        deadline: std::time::Instant,
        cancel: &CancellationToken,
    ) -> Result<Option<irmind_app::CitationEvidence>, AppError> {
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        if std::time::Instant::now() >= deadline {
            return Ok(None);
        }
        let case = self.get_case(id)?;
        let out_of_scope = |_| {
            AppError::Fixed(irmind_app::FixedAppError::AdapterPolicy(
                irmind_app::AdapterPolicyError::GraphFilterOutsideCaseScope,
            ))
        };
        let scope = CaseScope::parse(&case.scope).map_err(out_of_scope)?;
        let catalog = self.query_catalog(id)?;
        if !catalog.contains_record_ordinal(source, index) {
            return Ok(None);
        }
        let windows = catalog.evtx_sources.contains(source);
        let linux_artifacts;
        let artifacts = if windows {
            catalog.artifacts.as_slice()
        } else if matches!(scope, CaseScope::LocalOnly) {
            linux_artifacts = catalog
                .iter()
                .filter(|ParquetArtifact::V3(artifact)| {
                    artifact.bindings().iter().any(|binding| {
                        binding.input().source() == source
                            && binding.decoder().id() == "parser-linux"
                            && binding.decoder().version() == "linux-source-v1"
                            && binding.mapping().is_some_and(|mapping| {
                                matches!(
                                    mapping.id(),
                                    "mapping-linux-auth-extraction" | "mapping-linux-sshd"
                                )
                            })
                    })
                })
                .cloned()
                .collect::<Vec<_>>();
            if linux_artifacts.is_empty() {
                return Ok(None);
            }
            linux_artifacts.as_slice()
        } else {
            return Ok(None);
        };
        let index = usize::try_from(index).map_err(storage)?;
        let Some((raw, time)) = self
            .parquet
            .queries(&catalog.source_names)
            .raw_native_until(id, artifacts, source.as_str(), index, deadline, cancel)?
        else {
            return Ok(None);
        };
        if !windows {
            return Ok(time.and_then(|time| {
                irmind_app::CitationEvidence::linux_user_add(&raw, time)
                    .or_else(|| irmind_app::CitationEvidence::linux_authentication(&raw, time))
            }));
        }
        let Ok(fields) = irmind_app::EvtxFields::parse_indexed(&raw, time) else {
            return Ok(None);
        };
        if let CaseScope::Remote {
            from, to, hosts, ..
        } = scope
        {
            let Some(time) = fields.time().map(irmind_app::IndexedTime::instant) else {
                return Ok(None);
            };
            let from = irmind_app::IndexedTime::from_rfc3339(&from, false).map_err(out_of_scope)?;
            let to = irmind_app::IndexedTime::from_rfc3339(&to, false).map_err(out_of_scope)?;
            if time < from.instant()
                || time >= to.instant()
                || !hosts.is_empty() && fields.computer().is_none_or(|value| !hosts.contains(value))
            {
                return Ok(None);
            }
        }
        Ok(Some(irmind_app::CitationEvidence::Evtx(fields)))
    }

    fn network_summary(
        &self,
        id: &CaseId,
        query: &irmind_domain::network_summary::NetworkSummaryQuery,
        guard: &dyn irmind_app::ContentGuard,
        cancel: &CancellationToken,
    ) -> Result<String, AppError> {
        if !matches!(
            CaseScope::parse(&self.get_case(id)?.scope),
            Ok(CaseScope::LocalOnly)
        ) {
            return Err(AppError::Policy(
                "Network summary requires local case scope".into(),
            ));
        }
        let catalog = self.query_catalog(id)?;
        let sources = catalog
            .source_decoders
            .iter()
            .filter_map(|(hash, decoder)| {
                decoder
                    .as_ref()
                    .filter(|(parser, version)| {
                        parser == "parser-pcap" && version == "pcap-source-v1"
                    })
                    .map(|_| hash.as_str().to_owned())
            })
            .collect::<std::collections::BTreeSet<_>>();
        if sources.is_empty() {
            return Err(AppError::Policy(
                "The case has no authenticated packet capture".into(),
            ));
        }
        self.parquet
            .queries_for_sources(&catalog.source_names, &sources)
            .network_summary(id, &catalog.artifacts, query, guard, cancel)
    }

    fn query_indexed_events(
        &self,
        id: &CaseId,
        query: &irmind_app::event_query::EventQuery,
        context: irmind_app::event_query::EventReadContext<'_>,
        cancel: &CancellationToken,
    ) -> Result<irmind_app::event_query::EventQueryAnswer, AppError> {
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        let case = self.get_case(id)?;
        let outside = || {
            irmind_app::FixedAppError::AdapterPolicy(
                irmind_app::AdapterPolicyError::GraphFilterOutsideCaseScope,
            )
        };
        let scope = CaseScope::parse(&case.scope).map_err(|_| outside())?;
        if !query.time.within_scope(&scope)
            || context
                .organization_scope
                .is_some_and(|scope| !query.time.within_scope(scope))
        {
            return Err(outside().into());
        }
        let catalog = self.query_catalog(id)?;
        self.parquet
            .event_query(id, &catalog, query, &scope, context, cancel)
    }

    fn query_indexed_evtx(
        &self,
        id: &CaseId,
        query: &irmind_domain::EvtxQuery,
        cancel: &CancellationToken,
    ) -> Result<irmind_app::EvtxQueryAnswer, AppError> {
        self.query_guarded_indexed_evtx(id, query, None, cancel)
    }

    fn query_guarded_indexed_evtx(
        &self,
        id: &CaseId,
        query: &irmind_domain::EvtxQuery,
        identity: Option<&str>,
        cancel: &CancellationToken,
    ) -> Result<irmind_app::EvtxQueryAnswer, AppError> {
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let case = self.get_case(id)?;
        let invalid = || {
            irmind_app::FixedAppError::AdapterPolicy(
                irmind_app::AdapterPolicyError::GraphFilterOutsideCaseScope,
            )
        };
        let scope = CaseScope::parse(&case.scope).map_err(|_| invalid())?;
        if !query.time.within_scope(&scope) || !(1..=50).contains(&query.limit) {
            return Err(invalid().into());
        }
        let catalog = self.query_catalog(id)?;
        if catalog.evtx_sources.is_empty() {
            return Ok(irmind_app::EvtxQueryAnswer {
                status: irmind_app::EvtxQueryStatus::Unavailable,
                ..irmind_app::EvtxQueryAnswer::default()
            });
        }
        let identity = identity.filter(|_| matches!(scope, CaseScope::LocalOnly));
        self.parquet
            .evtx_query(id, &catalog, query, &scope, (deadline, identity), cancel)
    }
}

fn format_raw(hash: &str, index: usize, raw: &str) -> String {
    const RECORD_BYTES: usize = 64 * 1024;
    let mut end = raw.len().min(RECORD_BYTES);
    while !raw.is_char_boundary(end) {
        end -= 1;
    }
    let suffix = if raw.len() > end { " [truncated]" } else { "" };
    format!("source={hash}#{index} {}{suffix}", &raw[..end])
}

impl LocalStore {
    fn raw_record_in_catalog(
        &self,
        id: &CaseId,
        catalog: &QueryCatalog,
        hash: &EvidenceHash,
        index: usize,
    ) -> Result<String, AppError> {
        let not_indexed = irmind_app::FixedAppError::AdapterPolicy(
            irmind_app::AdapterPolicyError::RecordPointerIsNotIndexedInThisCase,
        );
        if !catalog.contains_record_ordinal(hash, index as u64) {
            return Err(not_indexed.into());
        }
        let raw = self
            .parquet
            .queries(&catalog.source_names)
            .raw_native(id, catalog, hash.as_str(), index, &CancellationToken::new())?
            .ok_or(not_indexed)?;
        Ok(format_raw(hash.as_str(), index, &raw))
    }

    fn query_artifacts(
        &self,
        id: &CaseId,
        filter: &GraphQueryFilter,
    ) -> Result<QueryCatalog, AppError> {
        let case = self.get_case(id)?;
        let scope = CaseScope::parse(&case.scope)
            .map_err(|_| AppError::Policy("invalid case scope".into()))?;
        if !filter.within_scope(&scope) {
            return Err(irmind_app::FixedAppError::AdapterPolicy(
                irmind_app::AdapterPolicyError::GraphFilterOutsideCaseScope,
            )
            .into());
        }
        self.query_catalog(id)
    }

    fn check_entity_query(
        &self,
        id: &CaseId,
        kind: &str,
        value: &str,
        limit: usize,
    ) -> Result<(), AppError> {
        self.get_case(id)?;
        if !irmind_domain::valid_entity(kind, value) || !(1..=20).contains(&limit) {
            return Err(AppError::Fixed(irmind_app::FixedAppError::AdapterPolicy(
                irmind_app::AdapterPolicyError::InvalidGraphQueryArguments,
            )));
        }
        Ok(())
    }
}

#[derive(Default)]
struct InitialEventInventory<'a> {
    files: usize,
    bytes: u64,
    rows: u64,
    evtx_files: usize,
    partition_days: Option<(&'a str, &'a str)>,
}

impl<'a> InitialEventInventory<'a> {
    fn read(artifacts: &'a [ParquetArtifact]) -> Self {
        let mut inventory = Self::default();
        for artifact in artifacts {
            let ParquetArtifact::V3(signed) = artifact;
            if signed.core().schema == irmind_domain::ArtifactSchemaV2::CommonEvents {
                inventory.files += 1;
                inventory.evtx_files += usize::from(is_evtx_event_artifact(artifact));
                inventory.bytes = inventory.bytes.saturating_add(artifact.size());
                inventory.rows = inventory.rows.saturating_add(signed.pipeline().rows());
                let date = artifact.partition_date();
                if date != "unknown" {
                    let (first, last) = inventory.partition_days.unwrap_or((date, date));
                    inventory.partition_days = Some((date.min(first), date.max(last)));
                }
            }
        }
        inventory
    }

    fn use_catalog_preview(&self) -> bool {
        // Preserve the full startup scan for EVTX-only cases and cases below
        // the existing ordered scan file limit.
        self.files != self.evtx_files && self.files > crate::parquet_store::MAX_QUERY_FILES
    }

    fn catalog_summary(&self) -> String {
        let dates = self.partition_days.map_or_else(
            || " Signed partition dates are unavailable.".to_owned(),
            |(first, last)| {
                format!(" Signed UTC partition days run from {first} through {last}, inclusive.")
            },
        );
        let Self {
            files, bytes, rows, ..
        } = self;
        format!(
            "Partial graph summary from the signed catalog: {rows} indexed rows in {files} event artifacts, \
             {bytes} bytes.{dates} Event rows were not scanned for this summary. Narrow the time \
             window and use a source or event selector where available. The summary cannot establish absence."
        )
    }
}

fn is_evtx_event_artifact(artifact: &ParquetArtifact) -> bool {
    let ParquetArtifact::V3(signed) = artifact;
    signed.core().schema == irmind_domain::ArtifactSchemaV2::CommonEvents
        && signed.core().parser_id == "parser-evtx"
}

fn with_coverage(filter: &GraphQueryFilter, output: String) -> String {
    match filter.coverage_notice() {
        Some(notice) => format!("{notice}\n{output}"),
        None => output,
    }
}

#[cfg(test)]
mod initial_inventory_tests {
    use super::InitialEventInventory;

    #[test]
    fn large_mixed_cases_use_the_partial_preview_and_keep_evtx() {
        let at_limit = InitialEventInventory {
            files: crate::parquet_store::MAX_QUERY_FILES,
            rows: 1_000_000,
            bytes: 48 * 1024 * 1024,
            ..InitialEventInventory::default()
        };
        assert!(!at_limit.use_catalog_preview());
        let above_limit = InitialEventInventory {
            files: crate::parquet_store::MAX_QUERY_FILES + 1,
            ..at_limit
        };
        assert!(above_limit.use_catalog_preview());
        assert!(
            InitialEventInventory {
                evtx_files: 1,
                ..above_limit
            }
            .use_catalog_preview()
        );
        assert!(
            !InitialEventInventory {
                evtx_files: above_limit.files,
                ..above_limit
            }
            .use_catalog_preview()
        );
    }
}
