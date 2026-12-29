//! Release-only probe of independent direct writers across consecutive groups.
use super::cloudtrail::inputs;
use crate::LocalStore;
use irmind_app::{
    AppError, CancellationToken, LargeCaseStore, MappedIngestRequest, PartitionLimits,
    StreamingEventParser,
    mapped_ingest::{CommittedArtifacts, MAPPED_GROUP_SOURCES},
    source_mapping::MappingCatalog,
};
use irmind_domain::{CaseId, V3PhysicalManifest};
use irmind_mod_mapping_cloudtrail::CloudTrailMapping;
use irmind_mod_parser_json::JsonSourceDecoder;
use std::{
    num::NonZeroU16,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

#[test]
#[ignore = "manual release-only synthetic CloudTrail staging probe"]
fn cloudtrail_consecutive_groups_are_parallel_before_ordered_publication() {
    let corpus =
        std::path::PathBuf::from(std::env::var_os("IRMIND_BENCH_CLOUDTRAIL_ROOT").unwrap());
    let mut paths = Vec::new();
    inputs(&corpus, &corpus, &mut paths);
    paths.sort_unstable();
    assert_eq!(paths.len(), 10_000);
    let sample_step = if std::env::var_os("IRMIND_BENCH_PARTITIONS_FULL").is_some() {
        1
    } else {
        10
    };
    let sample = paths.into_iter().step_by(sample_step).collect::<Vec<_>>();
    let groups = sample.chunks(MAPPED_GROUP_SOURCES).collect::<Vec<_>>();
    let catalog = Arc::new(
        MappingCatalog::freeze(
            vec![Arc::new(JsonSourceDecoder)],
            vec![Arc::new(CloudTrailMapping::new().unwrap())],
        )
        .unwrap(),
    );
    let parser = catalog
        .decoder_selection("parser-json", "json-source-v1")
        .unwrap();
    let cpu: u16 = std::env::var("IRMIND_BENCH_PARTITIONS_CPU")
        .unwrap()
        .parse()
        .unwrap();
    assert!(matches!(cpu, 2 | 4 | 8));
    let case = CaseId::parse("44444444-4444-4444-8444-444444444444").unwrap();
    let corpus = corpus.as_path();
    let compressed = sample
        .iter()
        .map(|path| corpus.join(path).metadata().unwrap().len())
        .sum::<u64>();
    let temporary = tempfile::tempdir().unwrap();
    let mut baseline = None;
    for lanes in lane_counts(cpu) {
        let start = Instant::now();
        let results = StagingProbe {
            temporary: temporary.path(),
            catalog: &catalog,
            parser: &parser,
            case: &case,
            corpus,
            groups: &groups,
            cpu,
        }
        .run(lanes);
        let elapsed = start.elapsed().as_secs_f64();
        let spent = results
            .iter()
            .map(|(_, _, spent)| spent.as_secs_f64())
            .sum::<f64>();
        let mut manifests = results
            .into_iter()
            .map(|(index, manifests, _)| (index, manifests))
            .collect::<Vec<_>>();
        manifests.sort_unstable_by_key(|(index, _)| *index);
        let artifacts = manifests
            .iter()
            .map(|(_, items)| items.len())
            .sum::<usize>();
        let digest = physical_manifest_digest(&manifests);
        if let Some(baseline) = &baseline {
            assert!(
                baseline == &manifests,
                "physical digests or boundaries changed with lane count"
            );
        } else {
            baseline = Some(manifests);
        }
        println!(
            "PARQUET_GROUP_LANES files={} groups={} artifacts={artifacts} compressed_bytes={compressed} cpu={cpu} lanes={lanes} wall_s={elapsed:.3} compressed_mb_s={:.3} aggregate_lane_wall_s={spent:.3} artifact_manifest_sha256={digest}",
            sample.len(),
            groups.len(),
            f64::from(u32::try_from(compressed).unwrap()) / elapsed / 1e6,
        );
    }
}

fn physical_manifest_digest(groups: &[(usize, Vec<V3PhysicalManifest>)]) -> String {
    use sha2::{Digest as _, Sha256};

    let mut digest = Sha256::new();
    for (index, manifests) in groups {
        digest.update((*index as u64).to_be_bytes());
        digest.update((manifests.len() as u64).to_be_bytes());
        for manifest in manifests {
            let payload = manifest.encode().unwrap();
            digest.update((payload.len() as u64).to_be_bytes());
            digest.update(payload.as_bytes());
        }
    }
    hex::encode(digest.finalize())
}

fn lane_counts(cpu: u16) -> Vec<u16> {
    match std::env::var("IRMIND_BENCH_PARTITIONS_LANES") {
        Ok(value) => {
            let count: u16 = value.parse().unwrap();
            assert!(matches!(count, 1 | 2 | 4 | 8) && count <= cpu);
            vec![count]
        }
        Err(_) if cpu == 2 => vec![1, 2],
        Err(_) => vec![1, cpu / 2, cpu],
    }
}

struct StagingProbe<'a> {
    temporary: &'a Path,
    catalog: &'a Arc<MappingCatalog>,
    parser: &'a dyn StreamingEventParser,
    case: &'a CaseId,
    corpus: &'a Path,
    groups: &'a [&'a [String]],
    cpu: u16,
}

impl StagingProbe<'_> {
    fn run(&self, lanes: u16) -> Vec<(usize, Vec<V3PhysicalManifest>, Duration)> {
        std::thread::scope(|scope| {
            let mut workers = Vec::new();
            for lane in 0..lanes {
                let root = self.temporary.join(format!("{lanes}-{lane}"));
                let catalog = self.catalog.clone();
                let parser = self.parser;
                let case = self.case;
                let groups = self.groups;
                workers.push(scope.spawn(move || {
                    let store = LocalStore::open_mapped(&root, catalog).unwrap();
                    store.set_parallel_worker_limit(NonZeroU16::new(self.cpu / lanes));
                    groups
                        .iter()
                        .enumerate()
                        .skip(usize::from(lane))
                        .step_by(usize::from(lanes))
                        .map(|(index, paths)| {
                            let (manifests, spent) =
                                stage_group(&store, case, self.corpus, parser, paths).unwrap();
                            (index, manifests, spent)
                        })
                        .collect::<Vec<_>>()
                }));
            }
            workers
                .into_iter()
                .flat_map(|worker| worker.join().unwrap())
                .collect::<Vec<_>>()
        })
    }
}

fn stage_group(
    store: &LocalStore,
    case: &CaseId,
    source: &Path,
    parser: &dyn StreamingEventParser,
    paths: &[String],
) -> Result<(Vec<V3PhysicalManifest>, Duration), AppError> {
    let start = Instant::now();
    // The sample stays below the partition caps and contains unique sources.
    // The production coordinator must still enforce the prior signed inventory.
    let request = MappedIngestRequest {
        case_id: case,
        source_root: source,
        relative_paths: paths,
        copy_original: false,
        parser,
        cloudtrail_guard: None,
        native_guard: None,
        committed_artifacts: CommittedArtifacts::Slice(&[]),
        limits: PartitionLimits::default(),
    };
    let prepared = store
        .prepare_mapped_ingest(request, &CancellationToken::new())?
        .unwrap();
    assert_eq!(prepared.metadata().sources.len(), paths.len());
    Ok((
        prepared
            .metadata()
            .projections
            .iter()
            .map(|p| p.physical().clone())
            .collect(),
        start.elapsed(),
    ))
}
