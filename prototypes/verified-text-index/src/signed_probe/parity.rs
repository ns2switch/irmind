//! Compare complete substring candidates with exact-only routing on signed rows.
use super::{Coordinate, Result, SignedArtifacts, address, custody};
use crate::{Generation, Manifest, VerifiedDirectory};
use irmind_domain::CaseId;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Instant;
use tantivy::collector::{Count, DocSetCollector};
use tantivy::directory::RamDirectory;
use tantivy::query::{BooleanQuery, Occur, Query, TermQuery};
use tantivy::schema::{INDEXED, IndexRecordOption, STORED, STRING, Schema, Value};
use tantivy::{Index, IndexSettings, TantivyDocument, Term, doc};

const ROW_SCOPE: u64 = 120_000;
const ROW_GRAM_LIMIT: usize = 1024;
const ROW_TEXT_LIMIT: usize = 16 * 1024;
const QUERY_GRAM_LIMIT: usize = 16;
const QUERY_TEXT_LIMIT: usize = 256;
const CANDIDATE_LIMIT: usize = 8_192;
const OVERFLOW: u64 = 1 << 24;

#[derive(Clone, Copy)]
enum Predicate {
    Substring(&'static str),
    Address(&'static str),
}

const QUERIES: &[Predicate] = &[
    Predicate::Substring("203.0.113.1"),
    Predicate::Substring("203.0.113.254"),
    Predicate::Substring("Object"),
    Predicate::Substring("Object\","),
    Predicate::Substring("zqv-absent-marker"),
    Predicate::Substring("é"),
    Predicate::Substring("IO"),
    Predicate::Address("203.0.113.1"),
    Predicate::Address("203.0.113.10"),
    Predicate::Address("203.0.113.254"),
];

impl Predicate {
    fn accepts(self, text: &str) -> bool {
        match self {
            Self::Address(ip) => address(text).as_deref() == Some(ip),
            Self::Substring("") => true,
            Self::Substring(prefix) if prefix.is_ascii() => text
                .as_bytes()
                .windows(prefix.len())
                .any(|value| value.eq_ignore_ascii_case(prefix.as_bytes())),
            Self::Substring(prefix) => text.to_lowercase().contains(&prefix.to_lowercase()),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Address(value) | Self::Substring(value) => value,
        }
    }
}

struct Fields {
    ip: tantivy::schema::Field,
    gram: tantivy::schema::Field,
    artifact: tantivy::schema::Field,
    row: tantivy::schema::Field,
    hash: tantivy::schema::Field,
    ordinal: tantivy::schema::Field,
}

#[derive(Debug, Eq, PartialEq)]
struct MatchSet {
    count: u64,
    ordered_coordinate_digest: [u8; 32],
}

#[derive(Default)]
struct Matches {
    count: u64,
    digest: Sha256,
}

impl Matches {
    fn push(&mut self, artifact: usize, row: usize, coordinate: &Coordinate) {
        self.count += 1;
        self.digest.update((artifact as u64).to_be_bytes());
        self.digest.update((row as u64).to_be_bytes());
        self.digest.update(coordinate.source.as_str());
        self.digest.update(coordinate.ordinal.to_be_bytes());
    }

    fn finish(self) -> MatchSet {
        MatchSet {
            count: self.count,
            ordered_coordinate_digest: self.digest.finalize().into(),
        }
    }
}

fn gram(window: &[u8]) -> u64 {
    window.iter().fold(0, |packed, &byte| {
        (packed << 8) | u64::from(byte.to_ascii_lowercase())
    })
}

fn is_sampled(gram: u64) -> bool {
    // All three bytes influence this fixed quarter of the ASCII gram space.
    gram.wrapping_mul(0x9e37_79b9) >> 30 & 3 == 0
}

fn row_grams(text: &str) -> BTreeSet<u64> {
    if text.len() > ROW_TEXT_LIMIT {
        return BTreeSet::from([OVERFLOW]);
    }
    let mut keys = BTreeSet::new();
    for window in text.as_bytes().windows(3) {
        if window.is_ascii() {
            let code = gram(window);
            if is_sampled(code) {
                keys.insert(code);
                if keys.len() > ROW_GRAM_LIMIT {
                    return BTreeSet::from([OVERFLOW]);
                }
            }
        }
    }
    keys
}

fn gram_term(field: tantivy::schema::Field, gram: u64) -> Box<dyn Query> {
    Box::new(TermQuery::new(
        Term::from_field_u64(field, gram),
        IndexRecordOption::Basic,
    ))
}

fn term(field: tantivy::schema::Field, key: &str) -> Box<dyn Query> {
    Box::new(TermQuery::new(
        Term::from_field_text(field, key),
        IndexRecordOption::Basic,
    ))
}

fn selector(predicate: Predicate, fields: &Fields, grams: bool) -> Option<Box<dyn Query>> {
    match predicate {
        Predicate::Address(ip) => Some(term(fields.ip, ip)),
        Predicate::Substring(text)
            if grams && text.is_ascii() && (3..=QUERY_TEXT_LIMIT).contains(&text.len()) =>
        {
            let keys = text
                .as_bytes()
                .windows(3)
                .map(gram)
                .filter(|&key| is_sampled(key))
                .take(QUERY_GRAM_LIMIT)
                .collect::<BTreeSet<_>>();
            if keys.is_empty() {
                return None;
            }
            let intersection = BooleanQuery::new(
                keys.iter()
                    .map(|key| (Occur::Must, gram_term(fields.gram, *key)))
                    .collect(),
            );
            Some(Box::new(BooleanQuery::new(vec![
                (Occur::Should, Box::new(intersection)),
                (Occur::Should, gram_term(fields.gram, OVERFLOW)),
            ])))
        }
        Predicate::Substring(_) => None,
    }
}

fn scan(artifacts: &SignedArtifacts, scope: &[usize], predicate: Predicate) -> Result<MatchSet> {
    let mut result = Matches::default();
    for &artifact in scope {
        artifacts.read(artifact, None, |row, coordinate, text| {
            if predicate.accepts(text) {
                result.push(artifact, row, &coordinate);
            }
            Ok(())
        })?;
    }
    Ok(result.finish())
}

fn candidates(
    searcher: &tantivy::Searcher,
    filter: &dyn Query,
    fields: &Fields,
) -> Result<Option<BTreeMap<usize, BTreeMap<usize, Coordinate>>>> {
    if searcher.search(filter, &Count)? > CANDIDATE_LIMIT {
        return Ok(None);
    }
    let mut hits = BTreeMap::<_, BTreeMap<_, _>>::new();
    for pointer in searcher.search(filter, &DocSetCollector)? {
        let doc = searcher.doc::<TantivyDocument>(pointer)?;
        let number = |field| {
            doc.get_first(field)
                .and_then(|value| value.as_u64())
                .ok_or_else(custody::invalid)
        };
        let artifact = usize::try_from(number(fields.artifact)?)?;
        let row = usize::try_from(number(fields.row)?)?;
        let hash = doc
            .get_first(fields.hash)
            .and_then(|value| value.as_str())
            .ok_or_else(custody::invalid)?;
        let coordinate = Coordinate {
            source: irmind_domain::EvidenceHash::parse(hash).map_err(|_| custody::invalid())?,
            ordinal: number(fields.ordinal)?,
        };
        if hits
            .entry(artifact)
            .or_default()
            .insert(row, coordinate)
            .is_some()
        {
            return Err(custody::invalid().into());
        }
    }
    Ok(Some(hits))
}

fn confirm(
    artifacts: &SignedArtifacts,
    scope: &[usize],
    predicate: Predicate,
    candidates: BTreeMap<usize, BTreeMap<usize, Coordinate>>,
) -> Result<MatchSet> {
    let mut matches = Matches::default();
    for (artifact, positions) in candidates {
        if !scope.contains(&artifact) {
            return Err(custody::invalid().into());
        }
        let rows = positions.keys().copied().collect();
        artifacts.read(artifact, Some(rows), |row, coordinate, text| {
            if positions.get(&row) != Some(&coordinate) {
                return Err(custody::invalid().into());
            }
            if predicate.accepts(text) {
                matches.push(artifact, row, &coordinate);
            }
            Ok(())
        })?;
    }
    Ok(matches.finish())
}

fn compare(
    artifacts: &SignedArtifacts,
    scope: &[usize],
    index: &Index,
    fields: &Fields,
    expected: &[MatchSet],
    grams: bool,
) -> Result<()> {
    let searcher = index.reader()?.searcher();
    for (&predicate, expected) in QUERIES.iter().zip(expected) {
        let start = Instant::now();
        let hits = match selector(predicate, fields, grams) {
            Some(filter) => candidates(&searcher, filter.as_ref(), fields)?,
            None => None,
        };
        let fast = hits.is_some();
        let actual = match hits {
            Some(hits) => confirm(artifacts, scope, predicate, hits)?,
            None => scan(artifacts, scope, predicate)?,
        };
        let elapsed = start.elapsed().as_secs_f64() * 1_000.0;
        if &actual != expected {
            return Err("result mismatch against authenticated Parquet".into());
        }
        println!(
            "mode={} query={:?} exact={} index={} matches={} elapsed_ms={elapsed:.3}",
            if grams { "trigrams" } else { "exact-only" },
            predicate.label(),
            matches!(predicate, Predicate::Address(_)),
            fast,
            actual.count,
        );
    }
    Ok(())
}

pub(super) fn measure(
    id: &CaseId,
    artifacts: &SignedArtifacts,
    root: &Path,
    full_scope: bool,
) -> Result<()> {
    let mut total = 0;
    let mut scope = Vec::new();
    for (position, artifact) in artifacts.artifacts.iter().enumerate() {
        total += artifact.rows;
        scope.push(position);
        if !full_scope && total >= ROW_SCOPE {
            break;
        }
    }
    println!("signed_artifacts={} rows={total}", scope.len());
    let expected = QUERIES
        .iter()
        .map(|&predicate| {
            let start = Instant::now();
            let matches = scan(artifacts, &scope, predicate)?;
            println!(
                "mode=parquet query={:?} exact={} matches={} elapsed_ms={:.3}",
                predicate.label(),
                matches!(predicate, Predicate::Address(_)),
                matches.count,
                start.elapsed().as_secs_f64() * 1_000.0,
            );
            Ok(matches)
        })
        .collect::<Result<Vec<_>>>()?;
    let case = uuid_bytes(id)?;
    let key = [42; 32];
    let mut coverage = Sha256::new();
    for &position in &scope {
        coverage.update(artifacts.artifacts[position].identity.as_str());
    }
    let covered = coverage.finalize().into();
    for with_grams in [false, true] {
        let mut builder = Schema::builder();
        let fields = Fields {
            ip: builder.add_text_field("address", STRING),
            gram: builder.add_u64_field("gram", INDEXED),
            artifact: builder.add_u64_field("artifact", STORED),
            row: builder.add_u64_field("row", STORED),
            hash: builder.add_text_field("source", STORED),
            ordinal: builder.add_u64_field("ordinal", STORED),
        };
        let start = Instant::now();
        let ram = RamDirectory::create();
        let index = Index::create(ram.clone(), builder.build(), IndexSettings::default())?;
        let mut writer = index.writer_with_num_threads(2, 64 << 20)?;
        let mut overflow = 0u64;
        for &position in &scope {
            artifacts.read(position, None, |offset, coordinate, text| {
                let mut doc = doc!(
                    fields.artifact => position as u64, fields.row => offset as u64,
                    fields.hash => coordinate.source.as_str(), fields.ordinal => coordinate.ordinal,
                );
                if let Some(ip) = address(text) {
                    doc.add_text(fields.ip, ip);
                }
                if with_grams {
                    for key in row_grams(text) {
                        overflow += u64::from(key == OVERFLOW);
                        doc.add_u64(fields.gram, key);
                    }
                }
                writer.add_document(doc)?;
                Ok(())
            })?;
        }
        writer.commit()?;
        writer.wait_merging_threads()?;
        let disk = tempfile::tempdir_in(root)?;
        super::indexed::export_snapshot(&index, &ram, disk.path())?;
        drop(index);
        drop(ram);
        let generation = Generation {
            case,
            epoch: 1,
            number: u64::from(with_grams),
            schema: 1,
            covered_artifact_digest: covered,
        };
        let manifest = Manifest::from_built_directory(disk.path(), generation.clone(), &key)?;
        let directory = VerifiedDirectory::open_with_read_limit(
            disk.path(),
            &manifest,
            &generation,
            Some(&key),
            crate::MAX_RANGE,
        )?;
        let index = Index::open(directory)?;
        println!(
            "mode={} bytes={} overflow_rows={overflow} build_auth_ms={:.3}",
            if with_grams { "trigrams" } else { "exact-only" },
            manifest.bytes(),
            start.elapsed().as_secs_f64() * 1_000.0,
        );
        compare(artifacts, &scope, &index, &fields, &expected, with_grams)?;
    }
    Ok(())
}

fn uuid_bytes(id: &CaseId) -> Result<[u8; 16]> {
    let mut bytes = [0; 16];
    hex::decode_to_slice(id.as_str().replace('-', ""), &mut bytes)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sampled_trigrams_keep_confirmable_rows_and_fall_back_for_unindexed_queries() -> Result<()> {
        let mut builder = Schema::builder();
        let fields = Fields {
            ip: builder.add_text_field("address", STRING),
            gram: builder.add_u64_field("gram", INDEXED),
            artifact: builder.add_u64_field("artifact", STORED),
            row: builder.add_u64_field("row", STORED),
            hash: builder.add_text_field("source", STORED),
            ordinal: builder.add_u64_field("ordinal", STORED),
        };
        let index = Index::create_in_ram(builder.build());
        let mut writer = index.writer_with_num_threads(1, 16 << 20)?;
        let large = format!("{}needle-in-field", "x".repeat(ROW_TEXT_LIMIT));
        let rows = ["NEEDLE-IN-FIELD beside café", large.as_str(), "unrelated"];
        for (position, row) in rows.iter().enumerate() {
            let mut record = doc!(fields.row => position as u64);
            for key in row_grams(row) {
                record.add_u64(fields.gram, key);
            }
            writer.add_document(record)?;
        }
        writer.commit()?;
        let searcher = index.reader()?.searcher();
        let predicate = Predicate::Substring("needle-in-field");
        let query = selector(predicate, &fields, true).ok_or("expected sampled trigrams")?;
        assert_eq!(searcher.search(query.as_ref(), &Count)?, 2);
        assert_eq!(rows.iter().filter(|row| predicate.accepts(row)).count(), 2);
        for query in ["", "io", "café"] {
            assert!(selector(Predicate::Substring(query), &fields, true).is_none());
        }
        assert!(Predicate::Substring("").accepts(""));
        assert!(selector(predicate, &fields, false).is_none());
        Ok(())
    }
}
