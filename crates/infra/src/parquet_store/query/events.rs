use super::{
    AppError, CancellationToken, CaseId, GraphQueryFilter, Instant, ParquetArtifact, Predicate,
    QUERY_DEADLINE, QueryStore, ScanFlow, ScanSpec, complete, text, time_rules,
};

impl QueryStore<'_> {
    pub(crate) fn search_native(
        &self,
        id: &CaseId,
        artifacts: &[ParquetArtifact],
        filter: &GraphQueryFilter,
        term: &str,
        limit: usize,
        cancel: &CancellationToken,
    ) -> Result<String, AppError> {
        self.search_answer(id, artifacts, filter, term, limit, cancel)?
            .strict()
    }
    pub(crate) fn search_answer(
        &self,
        id: &CaseId,
        artifacts: &[ParquetArtifact],
        filter: &GraphQueryFilter,
        term: &str,
        limit: usize,
        cancel: &CancellationToken,
    ) -> Result<super::QueryAnswer<String>, AppError> {
        if term.trim().is_empty() || term.len() > 128 || !(1..=20).contains(&limit) {
            return Err(AppError::Policy("invalid Parquet search arguments".into()));
        }
        let mut hits = Vec::new();
        let precise = artifacts.iter().any(|a| a.precise_metadata().is_some());
        let mut rules = time_rules(filter);
        rules.push(Predicate::ContainsIgnoreCase("text", term.into()));
        let status = self.scan_artifacts(
            ScanSpec {
                id,
                artifacts,
                filter,
                schema: "irmind-events-v4",
                columns: &["event_time", "event", "source_hash", "record_index"],
                predicates: &rules,
                deadline: Instant::now() + QUERY_DEADLINE,
                cancel,
            },
            |batch| {
                super::retained::retain_batch(batch, &mut hits, limit, true, precise)?;
                Ok(ScanFlow::Continue)
            },
        )?;
        if hits.is_empty() {
            return Ok(super::QueryAnswer::scanned(
                "no indexed matches".into(),
                status,
            ));
        }
        Ok(super::QueryAnswer::scanned(
            hits.into_iter()
                .map(|hit| {
                    let at = hit.at.chars().take(32).collect::<String>();
                    let event = hit.annotated_event().chars().take(160).collect::<String>();
                    format!("{at} {event} source={}", hit.source())
                })
                .collect::<Vec<_>>()
                .join("\n"),
            status,
        ))
    }

    pub(crate) fn raw_native(
        &self,
        id: &CaseId,
        artifacts: &[ParquetArtifact],
        hash: &str,
        index: usize,
        cancel: &CancellationToken,
    ) -> Result<Option<String>, AppError> {
        let selected = artifacts
            .iter()
            .filter(|artifact| {
                artifact
                    .source_hashes()
                    .iter()
                    .any(|item| item.as_str() == hash)
            })
            .cloned()
            .collect::<Vec<_>>();
        let mut value = None;
        let status = self.scan_artifacts(
            ScanSpec {
                id,
                artifacts: &selected,
                filter: &GraphQueryFilter::default(),
                schema: "irmind-events-v4",
                columns: &["text"],
                predicates: &[
                    Predicate::Equal("source_hash", hash.into()),
                    Predicate::Index(u64::try_from(index).map_err(super::super::storage)?),
                ],
                deadline: Instant::now() + QUERY_DEADLINE,
                cancel,
            },
            |batch| {
                if batch.num_rows() > 0 {
                    value = Some(text(batch, "text", 0)?.into());
                    Ok(ScanFlow::Stop)
                } else {
                    Ok(ScanFlow::Continue)
                }
            },
        )?;
        complete(status)?;
        Ok(value)
    }

    pub(crate) fn summary_native(
        &self,
        id: &CaseId,
        artifacts: &[ParquetArtifact],
        cancel: &CancellationToken,
    ) -> Result<String, AppError> {
        self.summary_answer(id, artifacts, cancel)?.strict()
    }
    pub(crate) fn summary_answer(
        &self,
        id: &CaseId,
        artifacts: &[ParquetArtifact],
        cancel: &CancellationToken,
    ) -> Result<super::QueryAnswer<String>, AppError> {
        let (mut count, mut first, mut last) = (
            0u64,
            None::<super::super::time_cell::TimeCell>,
            None::<super::super::time_cell::TimeCell>,
        );
        let (mut common_records, mut classified_records, mut known_outcomes) = (0u64, 0u64, 0u64);
        let mut operational = 0u64;
        let mut columns = vec!["event_time", "event_category_bits", "event_outcome"];
        if self.evtx_sources.is_some() {
            columns.extend(["text", "source_hash"]);
        }
        let status = self.scan_artifacts(
            ScanSpec {
                id,
                artifacts,
                filter: &GraphQueryFilter::default(),
                schema: "irmind-events-v4",
                columns: &columns,
                predicates: &[],
                deadline: Instant::now() + QUERY_DEADLINE,
                cancel,
            },
            |batch| {
                if let (Some(categories), Some(outcomes)) = (
                    batch
                        .column_by_name("event_category_bits")
                        .and_then(|v| v.as_any().downcast_ref::<arrow_array::UInt32Array>()),
                    batch
                        .column_by_name("event_outcome")
                        .and_then(|v| v.as_any().downcast_ref::<arrow_array::UInt8Array>()),
                ) {
                    common_records += batch.num_rows() as u64;
                    classified_records +=
                        categories.values().iter().filter(|v| **v != 0).count() as u64;
                    known_outcomes += outcomes.values().iter().filter(|v| **v != 0).count() as u64;
                }
                if let Some(sources) = self.evtx_sources {
                    operational += operational_count(batch, sources)?;
                }
                super::extrema::accumulate(
                    batch,
                    &mut count,
                    &mut first,
                    &mut last,
                    self.store.profile.as_deref(),
                )?;
                Ok(ScanFlow::Continue)
            },
        )?;
        let mut summary = format!(
            "Parquet records={count}; first={}; last={}",
            first.map_or_else(String::new, |t| t.display()),
            last.map_or_else(String::new, |t| t.display())
        );
        if self.source_subset.is_none()
            && artifacts.iter().any(|a| {
                a.precise_metadata().is_some_and(|v| {
                    matches!(
                        v.builder_version.as_str(),
                        crate::parquet_store::common_format::BUILDER
                            | irmind_domain::PARQUET_LAYOUT_BUILDER_V1
                    )
                })
            })
        {
            summary.push_str(&partition_coverage(artifacts));
        }
        if super::scoped::available(artifacts) {
            use std::fmt::Write as _;
            write!(summary, "; common records={common_records}/{count}; categorized={classified_records}/{count}; known outcomes={known_outcomes}/{count}; other records remain unclassified").map_err(super::super::storage)?;
        }
        if operational != 0 {
            use std::fmt::Write as _;
            write!(summary, "; diagnostic or operational EVTX={operational}")
                .map_err(super::super::storage)?;
        }
        Ok(super::QueryAnswer::scanned(summary, status))
    }
}

fn operational_count(
    batch: &arrow_array::RecordBatch,
    sources: &std::collections::BTreeSet<String>,
) -> Result<u64, AppError> {
    let mut count = 0;
    for row in 0..batch.num_rows() {
        let hash = text(batch, "source_hash", row)?;
        if sources.contains(hash)
            && crate::graph_port::operational::is_diagnostic_evtx(true, text(batch, "text", row)?)
        {
            count += 1;
        }
    }
    Ok(count)
}

fn partition_coverage(artifacts: &[ParquetArtifact]) -> String {
    use irmind_domain::{
        ArtifactSchemaV2, PartitionOverflowReason as Reason, ScopePartitionValue as Value,
    };
    let (mut files, mut overflow, mut cardinality, mut tuples, mut invalid) =
        (0usize, 0usize, 0usize, 0usize, 0usize);
    for artifact in artifacts {
        let Some(v) = artifact.precise_metadata() else {
            continue;
        };
        if !matches!(
            v.builder_version.as_str(),
            crate::parquet_store::common_format::BUILDER | irmind_domain::PARQUET_LAYOUT_BUILDER_V1
        ) || !matches!(v.schema, ArtifactSchemaV2::CommonEvents)
        {
            continue;
        }
        files += 1;
        let has = |reason| {
            v.partition
                .scopes
                .iter()
                .any(|s| s.value == Value::Overflow(reason))
        };
        let card = has(Reason::Cardinality);
        let tuple = has(Reason::TupleBudget);
        let bad = has(Reason::UnrepresentableValue);
        overflow += usize::from(card || tuple || bad);
        cardinality += usize::from(card);
        tuples += usize::from(tuple);
        invalid += usize::from(bad);
    }
    format!(
        "; partitioned event files={files}; overflow files={overflow} (cardinality={cardinality}, tuple-budget={tuples}, unrepresentable-value={invalid})"
    )
}
