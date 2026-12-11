use super::{Coordinate, QUERIES, Query, Result, SignedArtifacts, address, custody};
use crate::{Generation, Manifest, VerifiedDirectory};
use irmind_domain::{CaseId, EvidenceHash};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    time::Instant,
};
use tantivy::collector::{Count, TopDocs};
use tantivy::directory::{Directory, RamDirectory};
use tantivy::query::TermQuery;
use tantivy::schema::{IndexRecordOption, STORED, STRING, Schema, TEXT, Value};
use tantivy::{Index, IndexSettings, ReloadPolicy, TantivyDocument, Term, doc};

struct Fields {
    body: tantivy::schema::Field,
    ip: tantivy::schema::Field,
    source: tantivy::schema::Field,
    ordinal: tantivy::schema::Field,
    physical_artifact: tantivy::schema::Field,
    physical_row: tantivy::schema::Field,
}

impl Fields {
    fn new() -> (Schema, Self) {
        let mut builder = Schema::builder();
        let fields = Self {
            body: builder.add_text_field("text", TEXT),
            ip: builder.add_text_field("ip_exact", STRING),
            source: builder.add_text_field("source_sha256", STORED),
            ordinal: builder.add_u64_field("record", STORED),
            physical_artifact: builder.add_u64_field("physical_artifact", STORED),
            physical_row: builder.add_u64_field("physical_row", STORED),
        };
        (builder.build(), fields)
    }
}

type Hits = BTreeMap<usize, BTreeMap<usize, Coordinate>>;

fn verify_hits(artifacts: &SignedArtifacts, hits: &Hits, query: Query) -> Result<(usize, usize)> {
    let mut verified = 0;
    let mut offsets = 0;
    for (&artifact, positions) in hits {
        let selected = positions.keys().copied().collect();
        offsets +=
            usize::from(
                artifacts.read(artifact, Some(selected), |offset, proof, text| {
                    let expected = positions.get(&offset).ok_or_else(custody::invalid)?;
                    if expected != &proof || !query.accepts(text, address(text).as_deref()) {
                        return Err(custody::invalid().into());
                    }
                    verified += 1;
                    Ok(())
                })?,
            );
    }
    Ok((verified, offsets))
}

pub(super) fn export_snapshot(index: &Index, ram: &RamDirectory, root: &Path) -> Result<()> {
    let mut files = index.directory().list_managed_files();
    for path in [PathBuf::from("meta.json"), PathBuf::from(".managed.json")] {
        if ram.exists(&path)? {
            files.insert(path);
        }
    }
    for path in files {
        let joined = root.join(&path);
        let bytes = ram.open_read(&path)?.read_bytes()?;
        std::fs::write(&joined, bytes.as_slice())?;
        std::fs::File::open(joined)?.sync_all()?;
    }
    Ok(())
}

fn coverage_digest(artifacts: &SignedArtifacts, selected: &[usize]) -> Result<[u8; 32]> {
    let mut hash = Sha256::new();
    hash.update(b"irmind-prototype-signed-parquet-coverage-v1\0");
    for &position in selected {
        hash.update(hex::decode(
            artifacts.artifacts[position].identity.as_str(),
        )?);
    }
    Ok(hash.finalize().into())
}

fn hit_pointer(document: &TantivyDocument, fields: &Fields) -> Result<(usize, usize, Coordinate)> {
    let number = |field| {
        document
            .get_first(field)
            .and_then(|v| v.as_u64())
            .ok_or_else(custody::invalid)
    };
    let source = document
        .get_first(fields.source)
        .and_then(|v| v.as_str())
        .ok_or_else(custody::invalid)?;
    Ok((
        usize::try_from(number(fields.physical_artifact)?)?,
        usize::try_from(number(fields.physical_row)?)?,
        Coordinate {
            source: EvidenceHash::parse(source).map_err(|_| custody::invalid())?,
            ordinal: number(fields.ordinal)?,
        },
    ))
}

#[derive(Default)]
struct Measurements {
    build_ms: f64,
    copy_ms: f64,
    verify_open_ms: f64,
    bytes: usize,
}

struct Scatter {
    selected: BTreeSet<usize>,
    pointers: Hits,
}

struct CachedShard {
    root: PathBuf,
    generation: Generation,
    manifest: Manifest,
}

impl CachedShard {
    fn verify(&self, key: &[u8; 32], read_limit: usize) -> Result<VerifiedDirectory> {
        Ok(VerifiedDirectory::open_with_read_limit(
            &self.root,
            &self.manifest,
            &self.generation,
            Some(key),
            read_limit,
        )?)
    }

    fn open(&self, key: &[u8; 32]) -> Result<tantivy::IndexReader> {
        open_reader(self.verify(key, crate::MAX_RANGE)?)
    }
}

fn open_reader(directory: VerifiedDirectory) -> Result<tantivy::IndexReader> {
    Ok(Index::open(directory)?
        .reader_builder()
        .reload_policy(ReloadPolicy::Manual)
        .doc_store_cache_num_blocks(2)
        .try_into()?)
}

struct Build<'a> {
    artifacts: &'a SignedArtifacts,
    dir: &'a Path,
    case: [u8; 16],
    measurements: Measurements,
    scatter: Scatter,
}

impl Build<'_> {
    fn shard(
        &mut self,
        number: usize,
        selected: &[usize],
        schema: &Schema,
        fields: &Fields,
        key: &[u8; 32],
    ) -> Result<CachedShard> {
        let ram = RamDirectory::create();
        let started = Instant::now();
        let index = Index::create(ram.clone(), schema.clone(), IndexSettings::default())?;
        let mut writer = index.writer_with_num_threads(2, 64 << 20)?;
        for &artifact in selected {
            self.artifacts.read(artifact, None, |offset, coordinate, text| {
                let mut document = doc!(fields.body => text, fields.source => coordinate.source.as_str(), fields.ordinal => coordinate.ordinal,
                    fields.physical_artifact => artifact as u64, fields.physical_row => offset as u64);
                if let Some(ip) = address(text) {
                    document.add_text(fields.ip, ip);
                }
                writer.add_document(document)?;
                if offset == 0 && self.scatter.selected.contains(&artifact) {
                    self.scatter.pointers.entry(artifact).or_default().insert(0, coordinate);
                }
                Ok(())
            })?;
        }
        writer.commit()?;
        writer.wait_merging_threads()?;
        self.measurements.build_ms += started.elapsed().as_secs_f64() * 1000.0;
        let shard = self.dir.join(number.to_string());
        std::fs::create_dir(&shard)?;
        let transfer = Instant::now();
        export_snapshot(&index, &ram, &shard)?;
        drop(index);
        drop(ram);
        self.measurements.copy_ms += transfer.elapsed().as_secs_f64() * 1000.0;
        let generation = Generation {
            case: self.case,
            epoch: 1,
            number: number as u64,
            schema: 1,
            covered_artifact_digest: coverage_digest(self.artifacts, selected)?,
        };
        let manifest = Manifest::from_built_directory(&shard, generation.clone(), key)?;
        self.measurements.bytes = self
            .measurements
            .bytes
            .checked_add(manifest.bytes())
            .filter(|&bytes| bytes <= (8usize << 30))
            .ok_or_else(custody::invalid)?;
        Ok(CachedShard {
            root: shard,
            generation,
            manifest,
        })
    }
}

fn find_hits(
    readers: impl IntoIterator<Item = Result<tantivy::IndexReader>>,
    fields: &Fields,
    query: Query,
) -> Result<(usize, usize, Hits)> {
    let term = match query {
        Query::Ip(ip) => Term::from_field_text(fields.ip, ip),
        Query::Word(word) => Term::from_field_text(fields.body, word),
    };
    let filter = TermQuery::new(term, IndexRecordOption::Basic);
    let mut candidates: Hits = BTreeMap::new();
    let mut total = 0;
    let mut selected = 0;
    for reader in readers {
        let searcher = reader?.searcher();
        if selected == 50 {
            total += searcher.search(&filter, &Count)?;
            continue;
        }
        let (count, docs) = searcher.search(
            &filter,
            &(Count, TopDocs::with_limit(50 - selected).order_by_score()),
        )?;
        total += count;
        selected += docs.len();
        for (_, pointer) in &docs {
            let document: TantivyDocument = searcher.doc(*pointer)?;
            let (artifact, row, coord) = hit_pointer(&document, fields)?;
            if candidates
                .entry(artifact)
                .or_default()
                .insert(row, coord)
                .is_some()
            {
                return Err(custody::invalid().into());
            }
        }
    }
    Ok((total, selected, candidates))
}

pub fn run(
    id: &CaseId,
    artifacts: &SignedArtifacts,
    expected: &[u64; QUERIES.len()],
    rows: u64,
) -> Result<()> {
    let (schema, fields) = Fields::new();
    let root = tempfile::tempdir()?;
    let by_day = by_day(artifacts);
    let mut build = Build {
        artifacts,
        dir: root.path(),
        case: case_bytes(id)?,
        measurements: Measurements::default(),
        scatter: Scatter {
            selected: (0..50)
                .map(|p| p * artifacts.artifacts.len() / 50)
                .collect(),
            pointers: BTreeMap::new(),
        },
    };
    // Disposable key material used only by the synthetic benchmark.
    let key = [42; 32];
    let shards = by_day
        .values()
        .enumerate()
        .map(|(number, selected)| build.shard(number + 1, selected, &schema, &fields, &key))
        .collect::<Result<Vec<_>>>()?;
    let cold_start = Instant::now();
    let readers = shards
        .iter()
        .map(|shard| shard.open(&key))
        .collect::<Result<Vec<_>>>()?;
    build.measurements.verify_open_ms = cold_start.elapsed().as_secs_f64() * 1000.0;
    let (found, _, initial_hits) = find_hits(readers.iter().cloned().map(Ok), &fields, QUERIES[0])?;
    let (checked, _) = verify_hits(artifacts, &initial_hits, QUERIES[0])?;
    if found as u64 != expected[0] || checked != found.min(50) {
        return Err(custody::invalid().into());
    }
    println!(
        "first_query_from_open_ms={:.3}",
        cold_start.elapsed().as_secs_f64() * 1000.0
    );
    if readers.iter().map(|r| r.searcher().num_docs()).sum::<u64>() != rows {
        return Err(custody::invalid().into());
    }
    let measurements = build.measurements;
    println!(
        "shards={} index_bytes={} build_ms={:.3} copy_ms={:.3} verified_open_ms={:.3}",
        readers.len(),
        measurements.bytes,
        measurements.build_ms,
        measurements.copy_ms,
        measurements.verify_open_ms
    );
    for trial in 1..=3 {
        for (number, (query, expected)) in QUERIES.iter().zip(expected).enumerate() {
            let start = Instant::now();
            let (count, selected, mut candidates) =
                find_hits(readers.iter().cloned().map(Ok), &fields, *query)?;
            let lookup = start.elapsed().as_secs_f64() * 1000.0;
            let verify = Instant::now();
            let (checked, offsets) = verify_hits(artifacts, &candidates, *query)?;
            let checked_ms = verify.elapsed().as_secs_f64() * 1000.0;
            if count as u64 != *expected || checked != selected || checked != count.min(50) {
                return Err(custody::invalid().into());
            }
            println!(
                "trial={trial} query={number} matches={count} verified={checked} files={} files_with_page_indexes={offsets} lookup_ms={lookup:.3} verified_ms={checked_ms:.3} total_ms={:.3}",
                candidates.len(),
                start.elapsed().as_secs_f64() * 1000.0
            );
            if trial == 1 && number == 0 {
                let forged = candidates
                    .values_mut()
                    .next()
                    .and_then(|p| p.values_mut().next())
                    .ok_or_else(custody::invalid)?;
                forged.ordinal = u64::MAX;
                if verify_hits(artifacts, &candidates, *query).is_ok() {
                    return Err(custody::invalid().into());
                }
                println!("wrong_ordinal_rejected=true");
            }
        }
        let start = Instant::now();
        let (checked, offsets) =
            verify_hits(artifacts, &build.scatter.pointers, Query::Word("getobject"))?;
        if checked != 50 || offsets != 50 {
            return Err(custody::invalid().into());
        }
        println!(
            "trial={trial} scattered_verified={checked} files_with_page_indexes={offsets} total_ms={:.3}",
            start.elapsed().as_secs_f64() * 1000.0
        );
    }
    Ok(())
}

// A public fixture constant, with no production key material or credentials.
const BENCHMARK_KEY: [u8; 32] = [42; 32];

pub fn build_benchmark_cache(id: &CaseId, artifacts: &SignedArtifacts, cache: &Path) -> Result<()> {
    std::fs::create_dir(cache)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(cache, std::fs::Permissions::from_mode(0o700))?;
    }
    let (schema, fields) = Fields::new();
    let case = case_bytes(id)?;
    let mut builder = Build {
        artifacts,
        dir: cache,
        case,
        measurements: Measurements::default(),
        scatter: Scatter {
            selected: BTreeSet::new(),
            pointers: BTreeMap::new(),
        },
    };
    for (number, selected) in by_day(artifacts).values().enumerate() {
        let shard = builder.shard(number + 1, selected, &schema, &fields, &BENCHMARK_KEY)?;
        let manifest = shard.manifest.encode_benchmark_manifest()?;
        let target = cache.join(format!("manifest-{}.json", number + 1));
        std::fs::write(&target, manifest)?;
        std::fs::File::open(target)?.sync_all()?;
    }
    Ok(())
}

pub fn reopen_benchmark_cache(
    id: &CaseId,
    artifacts: &SignedArtifacts,
    cache: &Path,
) -> Result<()> {
    let start = Instant::now();
    let (_, fields) = Fields::new();
    let readers = open_shards(id, artifacts, cache)?;
    let authenticated_ms = start.elapsed().as_secs_f64() * 1000.0;
    let (count, _, pointers) = find_hits(readers.iter().cloned().map(Ok), &fields, QUERIES[0])?;
    let (verified, _) = verify_hits(artifacts, &pointers, QUERIES[0])?;
    if count != 80_864 || verified != 50 {
        return Err(custody::invalid().into());
    }
    println!(
        "restart_index_open_ms={authenticated_ms:.3} restart_index_first_verified_ms={:.3} matches={count} verified={verified}",
        start.elapsed().as_secs_f64() * 1000.0
    );
    Ok(())
}

fn verify_shards(
    id: &CaseId,
    artifacts: &SignedArtifacts,
    cache: &Path,
    read_limit: usize,
) -> Result<Vec<VerifiedDirectory>> {
    use std::io::Read as _;
    let case = case_bytes(id)?;
    let mut directories = Vec::new();
    for (number, selected) in by_day(artifacts).values().enumerate() {
        let number = number + 1;
        let generation = Generation {
            case,
            epoch: 1,
            number: number as u64,
            schema: 1,
            covered_artifact_digest: coverage_digest(artifacts, selected)?,
        };
        let mut data = Vec::new();
        let relative = PathBuf::from(format!("manifest-{number}.json"));
        irmind_fs::open_regular_no_follow(cache, &relative)?
            .take(65_537)
            .read_to_end(&mut data)?;
        if data.len() > 65_536 {
            return Err(custody::invalid().into());
        }
        let manifest = Manifest::decode_benchmark_manifest(&data, generation.clone())?;
        let shard = CachedShard {
            root: cache.join(number.to_string()),
            generation,
            manifest,
        };
        directories.push(shard.verify(&BENCHMARK_KEY, read_limit)?);
    }
    Ok(directories)
}

fn open_shards(
    id: &CaseId,
    artifacts: &SignedArtifacts,
    cache: &Path,
) -> Result<Vec<tantivy::IndexReader>> {
    verify_shards(id, artifacts, cache, crate::MAX_RANGE)?
        .into_iter()
        .map(open_reader)
        .collect()
}

struct SessionReaders {
    authenticated: Vec<VerifiedDirectory>,
    retained: Vec<tantivy::IndexReader>,
    budget: std::sync::Arc<crate::SessionBudget>,
}

impl SessionReaders {
    fn new(
        authenticated: Vec<VerifiedDirectory>,
        max_retained: usize,
        budget: std::sync::Arc<crate::SessionBudget>,
    ) -> Result<Self> {
        let retained = authenticated
            .iter()
            .take(max_retained)
            .cloned()
            .map(|directory| open_reader(directory.in_session(&budget)?))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            authenticated,
            retained,
            budget,
        })
    }

    fn readers(&self) -> impl Iterator<Item = Result<tantivy::IndexReader>> + '_ {
        self.retained.iter().cloned().map(Ok).chain(
            self.authenticated
                .iter()
                .skip(self.retained.len())
                .cloned()
                .map(|directory| open_reader(directory.in_session(&self.budget)?)),
        )
    }
}

pub(super) fn measure_session(
    home: &Path,
    id: CaseId,
    fingerprint: &str,
    cache: &Path,
) -> Result<()> {
    use std::sync::{Arc, mpsc};

    let max_retained = match std::env::var("IRMIND_PROTOTYPE_RETAINED_READERS") {
        Ok(value) => value.parse::<usize>()?.min(80),
        Err(std::env::VarError::NotPresent) => 0,
        Err(error) => return Err(error.into()),
    };
    let read_limit = match std::env::var("IRMIND_PROTOTYPE_INDEX_READ_BYTES") {
        Ok(value) => value.parse::<usize>()?.min(crate::MAX_RANGE),
        Err(std::env::VarError::NotPresent) => crate::MAX_RANGE,
        Err(error) => return Err(error.into()),
    };
    let session_bytes = match std::env::var("IRMIND_PROTOTYPE_INDEX_SESSION_BYTES") {
        Ok(value) => value.parse::<usize>()?.min(256 * 1024 * 1024),
        Err(std::env::VarError::NotPresent) => 256 * 1024 * 1024,
        Err(error) => return Err(error.into()),
    };
    let reader_bytes = session_bytes.min(128 * 1024 * 1024);
    let budget = crate::SessionBudget::new(session_bytes, reader_bytes);
    let started = Instant::now();
    let (catalog_tx, catalog_rx) = mpsc::sync_channel(1);
    let (index_tx, index_rx) = mpsc::sync_channel(1);
    let (home, fingerprint, cache) = (home.to_owned(), fingerprint.to_owned(), cache.to_owned());
    let warmup = std::thread::Builder::new()
        .name("irmind-signed-search-warmup".into())
        .spawn(move || {
            let Ok(catalog) = super::authenticate(&home, &id, &fingerprint) else {
                return;
            };
            let catalog = Arc::new(catalog);
            if catalog_tx.send(Arc::clone(&catalog)).is_ok() {
                let readers = verify_shards(&id, &catalog, &cache, read_limit)
                    .and_then(|directories| SessionReaders::new(directories, max_retained, budget))
                    .map_err(|_| custody::invalid());
                let _ = index_tx.send(readers);
            }
        })?;
    println!(
        "session_dispatched_ms={:.3} route=parquet reason=index_authenticating",
        started.elapsed().as_secs_f64() * 1000.0,
    );
    // Both routes share the one authenticated catalog. No search starts a
    // second authentication, even when it arrives during background warmup.
    let artifacts = catalog_rx.recv()?;
    let (_, fields) = Fields::new();
    let (fallback_count, fallback_ms) = partition_fallback(&artifacts, 1, QUERIES[0])?;
    let (seven_day_count, seven_day_ms) = partition_fallback(&artifacts, 7, QUERIES[2])?;
    if seven_day_count != 0 {
        return Err(custody::invalid().into());
    }
    println!("range_days=7 route=parquet matches={seven_day_count} total_ms={seven_day_ms:.3}");
    let readers = index_rx.recv()?;
    warmup.join().map_err(|_| custody::invalid())?;
    let Ok(readers) = readers else {
        println!("route=parquet reason=index_unavailable fallback_matches={fallback_count}");
        return Ok(());
    };
    let ready_ms = started.elapsed().as_secs_f64() * 1000.0;
    let Ok((first_day_count, _, first_day_hits)) =
        find_hits(readers.readers().take(1), &fields, QUERIES[0])
    else {
        println!("route=parquet reason=index_unavailable fallback_matches={fallback_count}");
        return Ok(());
    };
    let (day_verified, _) = verify_hits(&artifacts, &first_day_hits, QUERIES[0])?;
    if first_day_count != fallback_count || day_verified != fallback_count.min(50) {
        return Err(custody::invalid().into());
    }
    println!(
        "parquet_fallback_ms={fallback_ms:.3} fallback_matches={fallback_count} session_ready_ms={ready_ms:.3} retained_readers={}",
        readers.retained.len()
    );
    for trial in 1..=3 {
        let query_start = Instant::now();
        let Ok((count, _, pointers)) = find_hits(readers.readers().take(7), &fields, QUERIES[2])
        else {
            println!(
                "range_days=7 route=parquet reason=index_unavailable matches={seven_day_count}"
            );
            break;
        };
        if count != seven_day_count || !pointers.is_empty() {
            return Err(custody::invalid().into());
        }
        println!(
            "range_days=7 trial={trial} route=verified_index matches={count} total_ms={:.3}",
            query_start.elapsed().as_secs_f64() * 1000.0,
        );
    }
    for query in QUERIES {
        let query_start = Instant::now();
        let Ok((count, _, pointers)) = find_hits(readers.readers(), &fields, query) else {
            println!("route=parquet reason=index_unavailable");
            let (counts, _, _) = super::baseline(&artifacts)?;
            println!("parquet_fallback_counts={counts:?}");
            break;
        };
        let (verified, _) = verify_hits(&artifacts, &pointers, query)?;
        if verified != count.min(50) {
            return Err(custody::invalid().into());
        }
        println!(
            "route=verified_index session_query_ms={:.3} matches={count} verified={verified}",
            query_start.elapsed().as_secs_f64() * 1000.0,
        );
    }
    Ok(())
}

fn partition_fallback(
    artifacts: &SignedArtifacts,
    days: usize,
    query: Query,
) -> Result<(usize, f64)> {
    let start = Instant::now();
    let partitions = by_day(artifacts);
    if partitions.len() < days {
        return Err(custody::invalid().into());
    }
    let mut count = 0;
    for &file in partitions.values().take(days).flatten() {
        artifacts.read(file, None, |_, _, text| {
            count += usize::from(query.accepts(text, address(text).as_deref()));
            Ok(())
        })?;
    }
    Ok((count, start.elapsed().as_secs_f64() * 1000.0))
}

fn case_bytes(id: &CaseId) -> Result<[u8; 16]> {
    Ok(hex::decode(id.as_str().replace('-', ""))?
        .try_into()
        .map_err(|_| custody::invalid())?)
}

fn by_day(artifacts: &SignedArtifacts) -> BTreeMap<&str, Vec<usize>> {
    let mut by_day = BTreeMap::<&str, Vec<usize>>::new();
    for (number, artifact) in artifacts.artifacts.iter().enumerate() {
        by_day
            .entry(artifact.physical.partition.date.as_str())
            .or_default()
            .push(number);
    }
    by_day
}

/// Exercise the index through the application adapter and actual engine lease.
/// The test run admits a sealed synthetic case with a pinned public fingerprint.
pub fn measure_engine_session(
    args: &[std::ffi::OsString],
    open: impl FnOnce(
        &Path,
        &CaseId,
        Vec<u8>,
        Box<
            dyn FnOnce(
                std::sync::Arc<dyn irmind_app::CaseLifecycleStore>,
            ) -> std::sync::Arc<dyn irmind_app::CaseLifecycleStore>,
        >,
    ) -> Result<(Box<dyn irmind_app::CaseLock>, [u8; 32])>,
) -> Result<()> {
    use crate::session_lifecycle::IndexedCaseSessions;
    use std::{
        sync::{Arc, OnceLock},
        time::Duration,
    };

    let engine_only = args.get(4).is_some_and(|mode| mode == "engine-only");
    if !(args.len() == 4 || (args.len() == 5 && engine_only)) {
        return Err(custody::invalid().into());
    }
    let home = PathBuf::from(&args[0]);
    let id = CaseId::parse(args[1].to_str().ok_or_else(custody::invalid)?)
        .map_err(|_| custody::invalid())?;
    let fingerprint = args[2].to_str().ok_or_else(custody::invalid)?.to_owned();
    let cache = PathBuf::from(&args[3]);
    let key = custody::fixture_key(&home, &id, &fingerprint)?;
    let copy = home.clone();
    let budget = crate::SessionBudget::new(256 * 1024 * 1024, 128 * 1024 * 1024);
    let installed = Arc::new(OnceLock::new());
    let agent = Arc::clone(&installed);
    let installer = move |storage: Arc<dyn irmind_app::CaseLifecycleStore>| {
        if engine_only {
            return storage;
        }
        let sessions = Arc::new(IndexedCaseSessions::new(
            storage,
            move |case, head, cancel| {
                let catalog =
                    custody::verified_catalog_at(&copy, case, &fingerprint, Some(head), cancel)
                        .ok()?;
                if cancel.is_cancelled() || catalog.record_limits.len() != super::CASE_SOURCES {
                    return None;
                }
                let signed = SignedArtifacts {
                    root: copy.join("parquet").join(case.as_str()),
                    artifacts: catalog.active,
                    limits: catalog.record_limits,
                };
                let dirs = verify_shards(case, &signed, &cache, crate::MAX_RANGE).ok()?;
                if cancel.is_cancelled() {
                    return None;
                }
                let readers = SessionReaders::new(dirs, 0, Arc::clone(&budget)).ok()?;
                Some((signed, readers))
            },
        ));
        let _ = agent.set(Arc::clone(&sessions));
        sessions as Arc<dyn irmind_app::CaseLifecycleStore>
    };
    let started = Instant::now();
    let (lease, head) = open(&home, &id, key, Box::new(installer))?;
    println!(
        "engine_open_ms={:.3}",
        started.elapsed().as_secs_f64() * 1000.0
    );
    if engine_only {
        return Ok(());
    }
    let sessions = installed.get().ok_or_else(custody::invalid)?;
    let timeout = Instant::now() + Duration::from_secs(120);
    let data = loop {
        if let Some(data) = sessions.ready(&id, head) {
            break data;
        }
        if Instant::now() >= timeout {
            return Err(custody::invalid().into());
        }
        std::thread::park_timeout(Duration::from_millis(50));
    };
    println!(
        "engine_index_ready_ms={:.3}",
        started.elapsed().as_secs_f64() * 1000.0
    );
    let (_, fields) = Fields::new();
    let (signed, readers) = data.as_ref();
    let (one_day_count, _) = partition_fallback(signed, 1, QUERIES[0])?;
    let positive_start = Instant::now();
    let (count, _, pointers) = find_hits(readers.readers().take(1), &fields, QUERIES[0])?;
    let (verified, _) = verify_hits(signed, &pointers, QUERIES[0])?;
    if count != one_day_count || verified != count.min(50) {
        return Err(custody::invalid().into());
    }
    println!(
        "engine_range_days=1 matches={count} verified={verified} total_ms={:.3}",
        positive_start.elapsed().as_secs_f64() * 1000.0
    );
    let (reference, _) = partition_fallback(signed, 7, QUERIES[2])?;
    for trial in 1..=3 {
        let started = Instant::now();
        let (count, _, pointers) = find_hits(readers.readers().take(7), &fields, QUERIES[2])?;
        if count != reference || !pointers.is_empty() {
            return Err(custody::invalid().into());
        }
        println!(
            "engine_range_days=7 trial={trial} matches={count} total_ms={:.3}",
            started.elapsed().as_secs_f64() * 1000.0
        );
    }
    drop(data);
    drop(lease);
    if sessions.ready(&id, head).is_some() {
        return Err(custody::invalid().into());
    }
    println!("engine_case_close_released_index=true");
    Ok(())
}
