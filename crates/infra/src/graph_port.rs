use crate::{
    AppError, AuditLog, CaseId, EvidenceGraph, LocalStore, Repository, TimelineEvent, storage,
};
use irmind_app::{CancellationToken, VerifiedIndexedCase};
use irmind_domain::{CaseScope, EvidenceHash, GraphQueryFilter, ParquetArtifact};

pub(crate) struct QueryCatalog {
    pub(crate) artifacts: Vec<ParquetArtifact>,
    record_limits: std::collections::BTreeMap<EvidenceHash, u64>,
    pub(crate) empty_evtx_sources: std::collections::BTreeSet<EvidenceHash>,
    pub(crate) source_decoders: std::collections::BTreeMap<EvidenceHash, Option<(String, String)>>,
    pub(crate) evtx_sources: std::collections::BTreeSet<EvidenceHash>,
    pub(crate) source_names: std::collections::BTreeMap<String, String>,
}
impl QueryCatalog {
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
        if !inventory.use_catalog_preview() {
            match self
                .parquet
                .queries(&artifacts.source_names)
                .summary_native(id, &artifacts, &CancellationToken::new())
            {
                Ok(summary) => return Ok(summary),
                Err(AppError::Fixed(irmind_app::FixedAppError::AdapterPolicy(
                    irmind_app::AdapterPolicyError::GraphQueryDeadline,
                ))) => {}
                Err(error) => return Err(error),
            }
        }
        let dates = inventory.partition_days.map_or_else(
            || " Signed partition dates are unavailable.".to_owned(),
            |(first, last)| {
                format!(" Signed UTC partition days run from {first} through {last}, inclusive.")
            },
        );
        let InitialEventInventory {
            files, bytes, rows, ..
        } = inventory;
        Ok(format!(
            "Partial graph summary from the signed catalog: {rows} indexed rows in {files} event artifacts, \
             {bytes} bytes.{dates} Event rows were not scanned for this summary. Narrow the time \
             window and use a source or event selector where available. The summary cannot establish absence."
        ))
    }

    fn initial_timeline(
        &self,
        id: &CaseId,
        limit: usize,
    ) -> Result<Option<Vec<TimelineEvent>>, AppError> {
        let filter = GraphQueryFilter::default();
        let artifacts = self.query_artifacts(id, &filter)?;
        if InitialEventInventory::read(&artifacts).use_catalog_preview() {
            return Ok(None);
        }
        self.parquet
            .queries(&artifacts.source_names)
            .timeline_native(id, &artifacts, &filter, limit, &CancellationToken::new())
            .map(Some)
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
        self.parquet
            .evtx_query(id, &catalog, query, &scope, deadline, cancel)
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
    has_non_evtx_events: bool,
    partition_days: Option<(&'a str, &'a str)>,
}

impl<'a> InitialEventInventory<'a> {
    fn read(artifacts: &'a [ParquetArtifact]) -> Self {
        let mut inventory = Self::default();
        for artifact in artifacts {
            let ParquetArtifact::V3(signed) = artifact;
            if signed.core().schema == irmind_domain::ArtifactSchemaV2::CommonEvents {
                inventory.files += 1;
                inventory.has_non_evtx_events |= signed.core().parser_id != "parser-evtx";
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
        // An EVTX-only investigation uses the chronological preview within its
        // existing Parquet deadline and file limit. A count of compressed rows
        // is not a reason to drop the small, authenticated chronology.
        self.files > crate::parquet_store::MAX_QUERY_FILES
            || (self.has_non_evtx_events && self.exceeds_scan())
    }

    fn exceeds_scan(&self) -> bool {
        // Compressed sizes alone cannot bound the number of decoded rows.
        // Only optional startup work uses these limits.
        self.files > 128 || self.bytes > 32 * 1024 * 1024 || self.rows > 100_000
    }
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
    fn evtx_preview_keeps_native_scan_within_the_existing_file_limit() {
        let evtx = InitialEventInventory {
            files: 129,
            rows: 150_000,
            ..InitialEventInventory::default()
        };
        assert!(!evtx.use_catalog_preview());
        assert!(
            InitialEventInventory {
                has_non_evtx_events: true,
                ..evtx
            }
            .use_catalog_preview()
        );
        assert!(
            InitialEventInventory {
                files: crate::parquet_store::MAX_QUERY_FILES + 1,
                ..evtx
            }
            .use_catalog_preview()
        );
    }

    #[test]
    fn startup_scan_is_bounded_even_for_highly_compressed_event_rows() {
        for stats in [
            InitialEventInventory {
                files: 129,
                ..InitialEventInventory::default()
            },
            InitialEventInventory {
                files: 1,
                bytes: 32 * 1024 * 1024 + 1,
                rows: 1,
                ..InitialEventInventory::default()
            },
            InitialEventInventory {
                files: 1,
                bytes: 1024,
                rows: 100_001,
                ..InitialEventInventory::default()
            },
        ] {
            assert!(stats.exceeds_scan());
        }
        assert!(
            !InitialEventInventory {
                files: 128,
                bytes: 32 * 1024 * 1024,
                rows: 100_000,
                ..InitialEventInventory::default()
            }
            .exceeds_scan()
        );
    }
}
