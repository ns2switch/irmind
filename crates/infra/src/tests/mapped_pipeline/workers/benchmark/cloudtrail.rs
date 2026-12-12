//! Phase counters for the synthetic `CloudTrail` volume generator.
use super::{ProfiledFixture, profiled_fixture_with_catalog, report_phases};
use irmind_app::{
    AppError, CancellationToken, LargeCaseUseCases, ParseReport, ParserIdentity, SourceDecoder,
    source_mapping::{
        DecodeBudget, DecodeInput, MappingCatalog, NormalizedSourceBudget, SourceInput,
        SourceRecordV1,
    },
};
use irmind_domain::Tainted;
use irmind_mod_mapping_cloudtrail::CloudTrailMapping;
use irmind_mod_parser_json::JsonSourceDecoder;
use std::{
    io::Read,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

#[derive(Default)]
struct Timings {
    admission_bytes: AtomicU64,
    admission_time: AtomicU64,
    admission_read_time: AtomicU64,
    capture_decodes: AtomicU64,
    decoded_bytes: AtomicU64,
    decode_bytes: AtomicU64,
    decode_time: AtomicU64,
    decode_cpu: AtomicU64,
    decode_read_time: AtomicU64,
}

struct MeasureRead<'a> {
    upstream: &'a mut dyn Read,
    bytes: &'a AtomicU64,
    time: &'a AtomicU64,
}
impl Read for MeasureRead<'_> {
    fn read(&mut self, data: &mut [u8]) -> std::io::Result<usize> {
        let started = Instant::now();
        let len = self.upstream.read(data)?;
        self.bytes.fetch_add(len as u64, Ordering::Relaxed);
        elapsed(self.time, started.elapsed());
        Ok(len)
    }
}

struct MeasuredJson(Arc<Timings>);
impl SourceDecoder for MeasuredJson {
    fn identity(&self) -> ParserIdentity<'_> {
        JsonSourceDecoder.identity()
    }

    fn normalized_source_budget_from_reader(
        &self,
        input: &mut dyn Read,
        size: u64,
        cancel: &CancellationToken,
    ) -> Result<Option<NormalizedSourceBudget>, AppError> {
        let mut reader = MeasureRead {
            upstream: input,
            bytes: &self.0.admission_bytes,
            time: &self.0.admission_read_time,
        };
        let started = Instant::now();
        let result =
            JsonSourceDecoder.normalized_source_budget_from_reader(&mut reader, size, cancel);
        elapsed(&self.0.admission_time, started.elapsed());
        result
    }

    fn supports_capture_decode(&self) -> bool {
        true
    }

    fn decode_capture(
        &self,
        input: SourceInput<'_>,
        budget: DecodeBudget,
        emit: &mut dyn FnMut(Tainted<SourceRecordV1>) -> Result<(), AppError>,
    ) -> Result<(ParseReport, NormalizedSourceBudget), AppError> {
        self.0.capture_decodes.fetch_add(1, Ordering::Relaxed);
        let proof = self.measure_decode(input, emit, |input, forward| {
            JsonSourceDecoder.decode_capture(input, budget, forward)
        })?;
        self.0
            .decoded_bytes
            .fetch_add(proof.1.decoded_bytes(), Ordering::Relaxed);
        Ok(proof)
    }

    fn decode_reader(
        &self,
        input: SourceInput<'_>,
        emit: &mut dyn FnMut(Tainted<SourceRecordV1>) -> Result<(), AppError>,
    ) -> Result<ParseReport, AppError> {
        self.decode_with_budget(DecodeInput::Reader(input), DecodeBudget::sequential(), emit)
    }

    fn decode_with_budget(
        &self,
        input: DecodeInput<'_>,
        budget: DecodeBudget,
        emit: &mut dyn FnMut(Tainted<SourceRecordV1>) -> Result<(), AppError>,
    ) -> Result<ParseReport, AppError> {
        self.measure_decode(input.into_reader(), emit, |input, forward| {
            JsonSourceDecoder.decode_with_budget(DecodeInput::Reader(input), budget, forward)
        })
    }
}

impl MeasuredJson {
    fn measure_decode<T>(
        &self,
        input: SourceInput<'_>,
        emit: &mut dyn FnMut(Tainted<SourceRecordV1>) -> Result<(), AppError>,
        read: impl FnOnce(
            SourceInput<'_>,
            &mut dyn FnMut(Tainted<SourceRecordV1>) -> Result<(), AppError>,
        ) -> Result<T, AppError>,
    ) -> Result<T, AppError> {
        let SourceInput { metadata, reader } = input;
        let mut reader = MeasureRead {
            upstream: reader,
            bytes: &self.0.decode_bytes,
            time: &self.0.decode_read_time,
        };
        let mut callback = Duration::ZERO;
        let cpu = crate::parquet_store::ParquetProfile::thread_cpu_nanos();
        let started = Instant::now();
        let result = read(
            SourceInput {
                metadata,
                reader: &mut reader,
            },
            &mut |row| {
                let start = Instant::now();
                let result = emit(row);
                callback += start.elapsed();
                result
            },
        );
        if let Some((start, end)) =
            cpu.zip(crate::parquet_store::ParquetProfile::thread_cpu_nanos())
        {
            self.0
                .decode_cpu
                .fetch_add(end.saturating_sub(start), Ordering::Relaxed);
        }
        elapsed(
            &self.0.decode_time,
            started.elapsed().saturating_sub(callback),
        );
        result
    }
}

fn elapsed(counter: &AtomicU64, duration: Duration) {
    counter.fetch_add(
        u64::try_from(duration.as_nanos()).unwrap(),
        Ordering::Relaxed,
    );
}

pub(super) fn inputs(root: &Path, directory: &Path, output: &mut Vec<String>) {
    for child in std::fs::read_dir(directory).unwrap() {
        let child = child.unwrap();
        let kind = child.file_type().unwrap();
        if kind.is_dir() {
            inputs(root, &child.path(), output);
        } else if kind.is_file() && child.file_name().to_string_lossy().ends_with(".json.gz") {
            output.push(
                child
                    .path()
                    .strip_prefix(root)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .replace('\\', "/"),
            );
        }
    }
}

#[test]
fn a_disordered_cloudtrail_capture_inflates_once_and_preserves_ordinals() {
    use irmind_app::EvidenceGraph;

    let source = tempfile::tempdir().unwrap();
    let source_name = "out-of-order.json.gz";
    let gzip = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testkit/fixtures/common/cloudtrail-out-of-order.json.gz"
    ));
    std::fs::write(source.path().join(source_name), gzip).unwrap();
    let timings = Arc::new(Timings::default());
    let catalog = Arc::new(
        MappingCatalog::freeze(
            vec![Arc::new(MeasuredJson(timings.clone()))],
            vec![Arc::new(CloudTrailMapping::new().unwrap())],
        )
        .unwrap(),
    );
    let data = tempfile::tempdir().unwrap();
    let ProfiledFixture {
        store,
        engine,
        catalog,
        ..
    } = profiled_fixture_with_catalog(data.path(), catalog);
    let case = engine
        .create_case("Synthetic CloudTrail order", "local only")
        .unwrap();
    let parser = catalog
        .decoder_selection("parser-json", "json-source-v1")
        .unwrap();
    let ingest = LargeCaseUseCases {
        engine: &engine,
        store: store.as_ref(),
        parser: &parser,
    };
    let cancel = CancellationToken::new();
    ingest
        .ingest_local_batch(
            &case.id,
            source.path(),
            &[source_name.into()],
            false,
            &cancel,
        )
        .unwrap();
    assert_eq!(timings.capture_decodes.load(Ordering::Relaxed), 1);
    assert_eq!(timings.admission_bytes.load(Ordering::Relaxed), 0);
    let timeline = store.timeline(&case.id, 3).unwrap();
    assert_eq!(timeline.len(), 3);
    for (second, ordinal) in [(0, 1), (1, 2), (2, 0)] {
        let event = timeline
            .iter()
            .find(|event| event.at == format!("2026-11-01T00:00:0{second}Z"))
            .unwrap();
        assert_eq!(event.record_index, ordinal);
        assert_eq!(
            event.evidence_hash,
            irmind_app::hex(&irmind_app::sha256(gzip))
        );
    }
    engine.verify(&case.id).unwrap();
}

fn calibrate_inflation(source: &Path, paths: &[String]) -> Result<(), AppError> {
    let cancel = CancellationToken::new();
    let mut compressed = 0;
    let mut decoded = 0;
    let started = Instant::now();
    let cpu_start = crate::parquet_store::ParquetProfile::thread_cpu_nanos();
    for path in paths {
        let mut file = std::fs::File::open(source.join(path)).unwrap();
        compressed += file.metadata().unwrap().len();
        let budget = JsonSourceDecoder
            .normalized_source_budget(&mut file, &cancel)?
            .unwrap();
        decoded += budget.decoded_bytes();
    }
    let cpu = cpu_start
        .zip(crate::parquet_store::ParquetProfile::thread_cpu_nanos())
        .map_or(0.0, |(start, end)| {
            Duration::from_nanos(end - start).as_secs_f64()
        });
    println!(
        "CLOUDTRAIL_INFLATE_CALIBRATION files={} compressed_bytes={compressed} decoded_bytes={decoded} cpu_s={cpu:.6} wall_s={:.6}",
        paths.len(),
        started.elapsed().as_secs_f64()
    );
    Ok(())
}

#[test]
#[ignore = "manual release-only phase profile for the synthetic volume benchmark"]
#[expect(
    clippy::too_many_lines,
    reason = "qualify the complete volume and capture-read counters together"
)]
fn benchmark_cloudtrail_volume_phases() -> Result<(), &'static str> {
    if cfg!(debug_assertions) {
        return Err("run the volume profile in release mode");
    }
    let source =
        std::path::PathBuf::from(std::env::var_os("IRMIND_BENCH_CLOUDTRAIL_ROOT").unwrap());
    let mut paths = Vec::new();
    let discovery = Instant::now();
    inputs(&source, &source, &mut paths);
    paths.sort_unstable();
    let discovery = discovery.elapsed();
    let count = std::env::var("IRMIND_BENCH_CLOUDTRAIL_FILES").unwrap_or_else(|_| "1000".into());
    let step = match (count.as_str(), paths.len()) {
        ("1000", 10_000) => 10,
        ("10000", 10_000) | ("80000", 80_000) => 1,
        _ => {
            return Err(
                "select 1000 or 10000 from the volume corpus, or the full 80000-source corpus",
            );
        }
    };
    let selected = paths.into_iter().step_by(step).collect::<Vec<_>>();
    // The independent run calibrates gzip and CRC without JSON parsing.
    if std::env::var_os("IRMIND_BENCH_CLOUDTRAIL_INFLATE_CALIBRATION").is_some() {
        return calibrate_inflation(&source, &selected).map_err(|_| "gzip calibration failed");
    }
    let timings = Arc::new(Timings::default());
    let catalog = Arc::new(
        MappingCatalog::freeze(
            vec![Arc::new(MeasuredJson(timings.clone()))],
            vec![Arc::new(CloudTrailMapping::new().unwrap())],
        )
        .unwrap(),
    );
    let data = tempfile::tempdir().unwrap();
    let ProfiledFixture {
        store,
        engine,
        catalog,
        profile,
        custody,
    } = profiled_fixture_with_catalog(data.path(), catalog);
    let workers = std::env::var("IRMIND_BENCH_CLOUDTRAIL_WORKERS")
        .ok()
        .map(|value| value.parse::<std::num::NonZeroU16>())
        .transpose()
        .map_err(|_| "benchmark worker cap must be a positive integer")?;
    store.set_parallel_worker_limit(workers);
    println!(
        "CLOUDTRAIL_THREAD_CPU available={}",
        profile.enable_cpu_profile()
    );
    let case = engine
        .create_case("Synthetic CloudTrail volume profile", "local only")
        .unwrap();
    let parser = catalog
        .decoder_selection("parser-json", "json-source-v1")
        .unwrap();
    let ingest = LargeCaseUseCases {
        engine: &engine,
        store: store.as_ref(),
        parser: &parser,
    };
    custody.reset();
    crate::sqlite::witness_metrics::start();
    let wall = Instant::now();
    let result = ingest
        .ingest_local_batch(
            &case.id,
            &source,
            &selected,
            false,
            &CancellationToken::new(),
        )
        .unwrap();
    assert_eq!(result.len(), selected.len());
    assert_eq!(
        timings.capture_decodes.load(Ordering::Relaxed),
        selected.len() as u64
    );
    assert_eq!(timings.admission_bytes.load(Ordering::Relaxed), 0);
    report_decode(&timings, selected.len(), discovery, wall.elapsed());
    crate::sqlite::witness_metrics::finish().report("ingest");
    profile.report_cpu_profile();
    profile.report_capture_concurrency();
    report_phases(&profile);
    custody.report();
    if std::env::var_os("IRMIND_BENCH_CLOUDTRAIL_SIGNED_INVENTORY").is_some() {
        verify_signed_inventory(store.as_ref(), &engine, &case.id);
    }
    Ok(())
}

fn verify_signed_inventory(
    store: &crate::LocalStore,
    engine: &irmind_app::Engine<'_>,
    case: &irmind_domain::CaseId,
) {
    use sha2::{Digest as _, Sha256};

    let verified = engine.verify(case).unwrap();
    let mut artifacts = store.signed_parquet_artifacts(case).unwrap().unwrap();
    artifacts.sort_by(|left, right| left.path().cmp(right.path()));
    let mut digest = Sha256::new();
    let cancel = CancellationToken::new();
    for artifact in &artifacts {
        irmind_app::LargeCaseStore::verify_artifact(store, case, artifact, &cancel).unwrap();
        let wire = artifact.encode().unwrap();
        digest.update((wire.len() as u64).to_be_bytes());
        digest.update(wire.as_bytes());
    }
    println!(
        "CLOUDTRAIL_SIGNED_INVENTORY entries={verified} artifacts={} sha256={}",
        artifacts.len(),
        hex::encode(digest.finalize()),
    );
}

fn report_decode(timings: &Timings, files: usize, discovery: Duration, wall: Duration) {
    let wall = wall.as_secs_f64();
    let bytes = |n: &AtomicU64| n.load(Ordering::Relaxed);
    let sec = |n: &AtomicU64| Duration::from_nanos(bytes(n)).as_secs_f64();
    println!(
        "CLOUDTRAIL_PHASE files={} discovery_s={:.6} wall_s={wall:.6} capture_decodes={} decoded_bytes={} admission_bytes={} admission_s={:.6} admission_read_and_hash_s={:.6} decode_bytes={} decode_without_callback_s={:.6} decode_read_and_hash_s={:.6} decode_cpu_including_callbacks_s={:.6}",
        files,
        discovery.as_secs_f64(),
        bytes(&timings.capture_decodes),
        bytes(&timings.decoded_bytes),
        bytes(&timings.admission_bytes),
        sec(&timings.admission_time),
        sec(&timings.admission_read_time),
        bytes(&timings.decode_bytes),
        sec(&timings.decode_time),
        sec(&timings.decode_read_time),
        sec(&timings.decode_cpu)
    );
}
