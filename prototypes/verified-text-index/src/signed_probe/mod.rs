mod bloom;
mod custody;
#[cfg(feature = "index-search")]
mod indexed;
#[cfg(feature = "index-search")]
mod parity;

use arrow_array::{Array, StringArray, UInt64Array};
use irmind_app::SearchArtifact;
use irmind_domain::{CaseId, EvidenceHash};
use parquet::arrow::{
    ProjectionMask,
    arrow_reader::{ArrowReaderOptions, ParquetRecordBatchReaderBuilder, RowSelection},
};
use parquet::file::metadata::PageIndexPolicy;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::Instant,
};

#[cfg(feature = "index-search")]
pub use custody::fixture_key;
#[cfg(feature = "index-search")]
pub use indexed::measure_engine_session;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const CASE_SOURCES: usize = 80_000;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Coordinate {
    pub source: EvidenceHash,
    pub ordinal: u64,
}

pub struct SignedArtifacts {
    root: PathBuf,
    artifacts: Vec<SearchArtifact>,
    limits: BTreeMap<EvidenceHash, u64>,
}

impl SignedArtifacts {
    pub fn read(
        &self,
        number: usize,
        selection: Option<Vec<usize>>,
        mut visit: impl FnMut(usize, Coordinate, &str) -> Result<()>,
    ) -> Result<bool> {
        let manifest = self.artifacts.get(number).ok_or_else(custody::invalid)?;
        let data = custody::verified_file(&self.root, &manifest.physical)?;
        let options = ArrowReaderOptions::new().with_page_index_policy(PageIndexPolicy::Optional);
        let builder = ParquetRecordBatchReaderBuilder::try_new_with_options(data, options)?;
        let has_page_offsets = builder.metadata().offset_index().is_some();
        let rows = usize::try_from(builder.metadata().file_metadata().num_rows())?;
        if rows != usize::try_from(manifest.rows)? {
            return Err(custody::invalid().into());
        }
        let indices = ["source_hash", "record_index", "text"]
            .iter()
            .map(|name| builder.schema().index_of(name))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mask = ProjectionMask::roots(builder.parquet_schema(), indices);
        let mut builder = builder.with_projection(mask);
        let mut positions = selection.as_ref().map(|values| values.iter().copied());
        if let Some(selected) = positions.clone() {
            if selected.clone().any(|offset| offset >= rows) {
                return Err(custody::invalid().into());
            }
            builder = builder.with_row_selection(RowSelection::from_consecutive_ranges(
                selected.map(|p| p..p + 1),
                rows,
            ));
        }
        let mut read = 0;
        for batch in builder.with_batch_size(1024).build()? {
            let batch = batch?;
            let source = batch
                .column_by_name("source_hash")
                .and_then(|a| a.as_any().downcast_ref::<StringArray>())
                .ok_or_else(custody::invalid)?;
            let ordinal = batch
                .column_by_name("record_index")
                .and_then(|a| a.as_any().downcast_ref::<UInt64Array>())
                .ok_or_else(custody::invalid)?;
            let text = batch
                .column_by_name("text")
                .and_then(|a| a.as_any().downcast_ref::<StringArray>())
                .ok_or_else(custody::invalid)?;
            for i in 0..batch.num_rows() {
                if source.is_null(i) || ordinal.is_null(i) || text.is_null(i) {
                    return Err(custody::invalid().into());
                }
                let hash = EvidenceHash::parse(source.value(i)).map_err(|_| custody::invalid())?;
                let ordinal = ordinal.value(i);
                if manifest
                    .physical
                    .source_hashes
                    .binary_search(&hash)
                    .is_err()
                    || self.limits.get(&hash).is_none_or(|bound| ordinal >= *bound)
                {
                    return Err(custody::invalid().into());
                }
                let offset = match &mut positions {
                    Some(p) => p.next().ok_or_else(custody::invalid)?,
                    None => read,
                };
                visit(
                    offset,
                    Coordinate {
                        source: hash,
                        ordinal,
                    },
                    text.value(i),
                )?;
                read += 1;
            }
        }
        if read != selection.as_ref().map_or(rows, Vec::len) {
            return Err(custody::invalid().into());
        }
        Ok(has_page_offsets)
    }
}

#[derive(Clone, Copy)]
pub enum Query {
    Ip(&'static str),
    Word(&'static str),
}
const QUERIES: [Query; 4] = [
    Query::Ip("203.0.113.1"),
    Query::Ip("203.0.113.10"),
    Query::Ip("203.0.113.254"),
    Query::Word("getobject"),
];

pub fn address(text: &str) -> Option<String> {
    let raw: serde_json::Value = serde_json::from_str(text).ok()?;
    raw.get("sourceIPAddress")?
        .as_str()?
        .parse::<std::net::IpAddr>()
        .ok()
        .map(|ip| ip.to_string())
}

impl Query {
    fn accepts(self, text: &str, address: Option<&str>) -> bool {
        match self {
            Self::Ip(match_ip) => address == Some(match_ip),
            Self::Word(word) => text
                .split(|c: char| !c.is_alphanumeric())
                .any(|part| part.eq_ignore_ascii_case(word)),
        }
    }
}

pub fn baseline(artifacts: &SignedArtifacts) -> Result<([u64; QUERIES.len()], u64, usize)> {
    let mut counts = [0; QUERIES.len()];
    let mut rows = 0;
    let mut offsets = 0;
    for i in 0..artifacts.artifacts.len() {
        offsets += usize::from(artifacts.read(i, None, |_, _, text| {
            let ip = address(text);
            rows += 1;
            for (counter, query) in counts.iter_mut().zip(QUERIES) {
                *counter += u64::from(query.accepts(text, ip.as_deref()));
            }
            Ok(())
        })?);
    }
    if counts[0] == 0 || counts[1] == 0 || counts[2] != 0 || counts[3] != rows {
        return Err(custody::invalid().into());
    }
    Ok((counts, rows, offsets))
}

fn authenticate(home: &Path, id: &CaseId, fingerprint: &str) -> Result<SignedArtifacts> {
    let start = Instant::now();
    let catalog = custody::verified_catalog(home, id, fingerprint)?;
    if catalog.record_limits.len() != CASE_SOURCES {
        return Err("expected the signed 80000-source synthetic case".into());
    }
    let artifacts = SignedArtifacts {
        root: home.join("parquet").join(id.as_str()),
        artifacts: catalog.active,
        limits: catalog.record_limits,
    };
    println!(
        "sources={} artifacts={} authenticate_catalog_ms={:.3}",
        artifacts.limits.len(),
        artifacts.artifacts.len(),
        start.elapsed().as_secs_f64() * 1000.0
    );
    Ok(artifacts)
}

pub fn run(args: &[std::ffi::OsString]) -> Result<()> {
    if !matches!(args.len(), 3 | 5) {
        return Err("expected synthetic home, case ID and trusted analyst fingerprint".into());
    }
    let home = Path::new(&args[0]);
    let id = CaseId::parse(args[1].to_str().ok_or_else(custody::invalid)?)
        .map_err(|_| custody::invalid())?;
    let fingerprint = args[2].to_str().ok_or_else(custody::invalid)?;
    #[cfg(feature = "index-search")]
    if args.get(3).and_then(|mode| mode.to_str()) == Some("session-cache") {
        return indexed::measure_session(home, id, fingerprint, Path::new(&args[4]));
    }
    if args.get(3).and_then(|mode| mode.to_str()) == Some("existing-entity-bloom") {
        return bloom::measure_published_entities(home, &id, fingerprint);
    }
    let artifacts = authenticate(home, &id, fingerprint)?;
    if args.get(3).and_then(|mode| mode.to_str()) == Some("column-bloom") {
        return bloom::measure(&artifacts, Path::new(&args[4]));
    }
    #[cfg(feature = "index-search")]
    if let Some(mode) = args.get(3) {
        let cache = Path::new(&args[4]);
        return match mode.to_str() {
            Some("build-cache") => indexed::build_benchmark_cache(&id, &artifacts, cache),
            Some("reopen-cache") => indexed::reopen_benchmark_cache(&id, &artifacts, cache),
            Some("substring-parity") => parity::measure(&id, &artifacts, cache, false),
            Some("substring-parity-full") => parity::measure(&id, &artifacts, cache, true),
            _ => Err(custody::invalid().into()),
        };
    }
    let start = Instant::now();
    let (counts, rows, offsets) = baseline(&artifacts)?;
    println!(
        "rows={rows} artifacts_with_page_index={offsets} full_scan_ms={:.3} expected={counts:?}",
        start.elapsed().as_secs_f64() * 1000.0
    );
    #[cfg(feature = "index-search")]
    indexed::run(&id, &artifacts, &counts, rows)?;
    Ok(())
}
