use super::{
    AppError, BTreeMap, BTreeSet, CancellationToken, CombinationDescriptor, Coverage, Descriptor,
    HashingOutput, Interval, LocalStore, ObservedRecords, Sha256, SourceCoverage, SourceLimitation,
    VerifiedIndexedCase, checked_coverage, cloudtrail_inputs, combinations, files, incomplete,
    invalid_source, is_evidence_checkpoint, storage,
};
use irmind_app::cloudtrail_aggregate::{CombinationQuery, InvestigationQuery};
use irmind_domain::ParquetArtifact;
use sha2::Digest as _;
use std::path::Path;

impl LocalStore {
    pub(crate) fn assemble_captured_cloudtrail(
        &self,
        case: &VerifiedIndexedCase<'_>,
        previous: Option<Descriptor>,
        cancel: &CancellationToken,
    ) -> Result<Descriptor, AppError> {
        let scratch = self.parquet.take_cloudtrail_partials(case.id())?;
        let filter = self.parquet.cloudtrail_operation_filter(case.id());
        let profile = filter.as_ref().and_then(|filter| filter.profile.as_ref());
        let started = profile.map(|_| std::time::Instant::now());
        let prepare = |file: &mut std::fs::File| {
            let catalog = self.query_catalog_from_verified_case(case)?;
            irmind_app::cloudtrail_aggregate::record_memory_phase("aggregate_catalog");
            let artifacts = cloudtrail_inputs(&catalog)?;
            let checkpoint = case
                .entries()
                .iter()
                .rfind(|entry| is_evidence_checkpoint(entry.kind))
                .ok_or_else(invalid_source)?;
            let head = irmind_app::hex(&checkpoint.hash);
            let length = case
                .entries()
                .partition_point(|entry| entry.seq <= checkpoint.seq);
            let expected = artifacts.keys().cloned().collect::<BTreeSet<_>>();
            let coverage = captured_coverage(&case.entries()[..length], &artifacts)?;
            irmind_app::cloudtrail_aggregate::record_memory_phase("aggregate_coverage");
            let root = self.parquet.case_dir(case.id())?;
            let file_indexes = expected.iter().map(String::as_str).collect::<Vec<_>>();
            let original_indexes = coverage
                .sources
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>();
            let spool = combinations::CombinationSpool::create(&root)?;
            let mut input = spool.input(&file_indexes, &original_indexes)?;
            let (mut included, mut observed) = if let Some(mut past) = previous {
                self.bind_cloudtrail_descriptor(case, &mut past)?;
                if !past.parquet_sha256.is_subset(&expected) {
                    return Err(incomplete());
                }
                self.import_previous_cloudtrail(case, &past, &mut input, cancel)?;
                (past.parquet_sha256, past.observed)
            } else {
                (BTreeSet::new(), ObservedRecords::default())
            };
            reduce_partials(
                &scratch,
                &artifacts,
                &root,
                (&mut included, &mut observed),
                &mut input,
                cancel,
            )?;
            if included != expected || included.is_empty() {
                return Err(incomplete());
            }
            drop(input);
            drop(catalog);
            irmind_app::cloudtrail_aggregate::record_memory_phase("aggregate_reduced_partials");
            self.check_verified_query_head(case)?;
            let mut output = HashingOutput {
                output: file,
                digest: Sha256::new(),
            };
            spool.write_to(&mut output, cancel)?;
            let descriptor = CombinationDescriptor::from_inputs(
                head,
                &expected,
                &coverage,
                observed,
                irmind_app::hex(&output.digest.finalize()),
            )
            .map_err(storage)?;
            Ok(Descriptor::from_combination(descriptor))
        };
        let result = self.stage_cloudtrail_aggregate(case, prepare)?.publish();
        if let Some(profile) = profile {
            super::filter::Profile::elapsed(started, &profile.merge_ns);
        }
        result
    }

    fn import_previous_cloudtrail(
        &self,
        case: &VerifiedIndexedCase<'_>,
        previous: &Descriptor,
        input: &mut combinations::CombinationInput<'_>,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        let root = self.cloudtrail_aggregate_directory(case.id())?;
        let name = files::file_name(previous)?;
        let check = || {
            if cancel.is_cancelled() {
                Err(AppError::Cancelled)
            } else {
                Ok(())
            }
        };
        let file = files::authenticated_file(&root, Path::new(&name), previous, check)?;
        let old_files = previous
            .parquet_sha256
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        let old_originals = previous
            .coverage
            .sources
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>();
        let operation = InvestigationQuery::DistinctTuple {
            dimensions: irmind_app::cloudtrail_aggregate::ALL_DIMENSIONS.into(),
            ranked: false,
            rank_by_distinct: None,
            filters: BTreeMap::new(),
            missing: BTreeSet::new(),
        };
        let mut count = 0u64;
        combinations::visit_file(
            file,
            CombinationQuery {
                operation: &operation,
                interval: Interval::ALL_ACQUIRED,
            },
            |row| {
                count = count.checked_add(row.count).ok_or_else(invalid_source)?;
                input.observe_previous(&row, &old_files, &old_originals)
            },
            check,
        )?;
        if count != previous.observed.records {
            return Err(incomplete());
        }
        Ok(())
    }
}

fn captured_coverage(
    entries: &[irmind_app::SignedEntry],
    artifacts: &BTreeMap<String, &ParquetArtifact>,
) -> Result<Coverage, AppError> {
    checked_coverage(
        entries,
        artifacts.values().copied(),
        Coverage {
            requested: Interval::ALL_ACQUIRED,
            unavailable_files: 0,
            sources: artifacts
                .values()
                .flat_map(|artifact| artifact.source_hashes())
                .map(|hash| {
                    (
                        hash.as_str().into(),
                        SourceCoverage {
                            windows: Vec::new(),
                            rejected_records: 0,
                            known_limitations: BTreeSet::from([
                                SourceLimitation::DataEventSelectorsUnknown,
                                SourceLimitation::TrailStartUnknown,
                                SourceLimitation::TrailContinuityUnverified,
                            ]),
                        },
                    )
                })
                .collect(),
        },
    )
}

fn reduce_partials(
    scratch: &[super::capture::Scratch],
    artifacts: &BTreeMap<String, &ParquetArtifact>,
    root: &Path,
    (included, observed): (&mut BTreeSet<String>, &mut ObservedRecords),
    input: &mut combinations::CombinationInput<'_>,
    cancel: &CancellationToken,
) -> Result<(), AppError> {
    for part in scratch {
        for (digest, rows) in part.files.values() {
            let Some(ParquetArtifact::V3(artifact)) = artifacts.get(digest).copied() else {
                return Err(incomplete());
            };
            if artifact.pipeline().rows() != *rows || !included.insert(digest.clone()) {
                return Err(incomplete());
            }
        }
        part.visit(root, cancel, |key, extents| {
            let first = (extents.first.0, extents.first.1);
            let last = (extents.last.0, extents.last.1);
            observed.records = observed
                .records
                .checked_add(extents.count)
                .ok_or_else(invalid_source)?;
            observed.first = Some(observed.first.map_or(first, |old| old.min(first)));
            observed.last = Some(observed.last.map_or(last, |old| old.max(last)));
            input.observe_captured(&key, &extents)
        })?;
    }
    Ok(())
}
