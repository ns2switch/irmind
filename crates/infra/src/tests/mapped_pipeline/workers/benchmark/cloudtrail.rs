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
    decode_bytes: AtomicU64,
    decode_time: AtomicU64,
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
        let SourceInput { metadata, reader } = input.into_reader();
        let mut reader = MeasureRead {
            upstream: reader,
            bytes: &self.0.decode_bytes,
            time: &self.0.decode_read_time,
        };
        let mut callback = Duration::ZERO;
        let started = Instant::now();
        let result = JsonSourceDecoder.decode_with_budget(
            DecodeInput::Reader(SourceInput {
                metadata,
                reader: &mut reader,
            }),
            budget,
            &mut |row| {
                let start = Instant::now();
                let result = emit(row);
                callback += start.elapsed();
                result
            },
        );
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

fn inputs(root: &Path, directory: &Path, output: &mut Vec<String>) {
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
#[ignore = "manual release-only phase profile for the synthetic volume benchmark"]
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
    assert_eq!(paths.len(), 10_000);
    let count = std::env::var("IRMIND_BENCH_CLOUDTRAIL_FILES").unwrap_or_else(|_| "1000".into());
    let step = match count.as_str() {
        "1000" => 10,
        "10000" => 1,
        _ => return Err("select 1000 or 10000 synthetic files"),
    };
    let selected = paths.into_iter().step_by(step).collect::<Vec<_>>();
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
    let wall = wall.elapsed().as_secs_f64();
    let bytes = |n: &AtomicU64| n.load(Ordering::Relaxed);
    let sec = |n: &AtomicU64| Duration::from_nanos(bytes(n)).as_secs_f64();
    println!(
        "CLOUDTRAIL_PHASE files={} discovery_s={:.6} wall_s={wall:.6} admission_bytes={} admission_s={:.6} admission_read_and_hash_s={:.6} decode_bytes={} decode_without_callback_s={:.6} decode_read_and_hash_s={:.6}",
        selected.len(),
        discovery.as_secs_f64(),
        bytes(&timings.admission_bytes),
        sec(&timings.admission_time),
        sec(&timings.admission_read_time),
        bytes(&timings.decode_bytes),
        sec(&timings.decode_time),
        sec(&timings.decode_read_time)
    );
    report_phases(&profile);
    custody.report();
    Ok(())
}
