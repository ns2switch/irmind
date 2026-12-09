#![forbid(unsafe_code)]

use irmind_verified_text_index_prototype::{Generation, Manifest, VerifiedDirectory};
use std::io;
use std::path::PathBuf;
use std::time::Instant;
use tantivy::collector::{Count, TopDocs};
use tantivy::directory::{Directory, RamDirectory};
use tantivy::query::TermQuery;
use tantivy::schema::{FAST, INDEXED, IndexRecordOption, STORED, STRING, Schema, TEXT, Value};
use tantivy::{Index, IndexSettings, ReloadPolicy, TantivyDocument, Term, doc};

fn fixture_ip(row: u64) -> String {
    format!("203.0.113.{}", row % 10 + 1)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let rows = std::env::args()
        .nth(1)
        .map_or(Ok(100_000u64), |s| s.parse())?;
    if !(50..=200_000).contains(&rows) {
        return Err(io::Error::other("prototype supports 50 to 200000 synthetic rows").into());
    }
    let root = tempfile::tempdir()?;
    let mut schema = Schema::builder();
    let text = schema.add_text_field("text", TEXT);
    let ip = schema.add_text_field("ip_exact", STRING);
    let coordinate = schema.add_u64_field("record", INDEXED | FAST | STORED);
    let ram = RamDirectory::create();
    let started = Instant::now();
    let index = Index::create(ram.clone(), schema.build(), IndexSettings::default())?;
    let mut writer = index.writer_with_num_threads(2, 64 << 20)?;
    for row in 0..rows {
        let address = fixture_ip(row);
        let body = format!("cloudtrail synthetic record {row} source {address} ConsoleLogin identity example-role eventCategory Management responseElements additionalEventData AWS session hash {row:064x} userAgent example-client requestParameters ARN arn:aws:iam::111122223333:role/ExampleResource
        eventVersion response sourceIPAddress synthetic account service endpoint connection example.invalid read event metadata eventName operation result requestId length bounded");
        writer.add_document(doc!(text => body, ip => address, coordinate => row))?;
    }
    writer.commit()?;
    writer.wait_merging_threads()?;
    let build = started.elapsed();
    let copy_started = Instant::now();
    let mut files = index.directory().list_managed_files();
    for name in ["meta.json", ".managed.json"] {
        let path = PathBuf::from(name);
        if ram.exists(&path)? {
            files.insert(path);
        }
    }
    for path in files {
        let joined = root.path().join(&path);
        let bytes = ram.open_read(&path)?.read_bytes()?;
        std::fs::write(&joined, bytes.as_slice())?;
        std::fs::File::open(joined)?.sync_all()?;
    }
    drop(index);
    drop(ram);
    let copy = copy_started.elapsed();
    let generation = Generation {
        case: [1; 16],
        epoch: 1,
        number: 1,
        schema: 1,
        covered_artifact_digest: [4; 32],
    };
    // Disposable key and digest values for the synthetic harness only.
    let key = [42; 32];
    let manifest = Manifest::from_built_directory(root.path(), generation.clone(), &key)?;
    let admitted = Instant::now();
    let directory = VerifiedDirectory::open(root.path(), &manifest, &generation, Some(&key))?;
    let index = Index::open(directory)?;
    let reader: tantivy::IndexReader = index
        .reader_builder()
        .reload_policy(ReloadPolicy::Manual)
        .try_into()?;
    let searcher = reader.searcher();
    let cold = admitted.elapsed();
    println!(
        "rows={rows} index_bytes={} build_ms={:.3} copy_ms={:.3} verified_open_ms={:.3}",
        manifest.bytes(),
        build.as_secs_f64() * 1000.0,
        copy.as_secs_f64() * 1000.0,
        cold.as_secs_f64() * 1000.0
    );
    for address in ["203.0.113.1", "203.0.113.10", "203.0.113.101"] {
        let query = TermQuery::new(Term::from_field_text(ip, address), IndexRecordOption::Basic);
        let query_started = Instant::now();
        let seen = searcher.search(&query, &(Count, TopDocs::with_limit(50).order_by_score()))?;
        for (_, pointer) in &seen.1 {
            let document: TantivyDocument = searcher.doc(*pointer)?;
            let row = document
                .get_first(coordinate)
                .and_then(|v| v.as_u64())
                .ok_or_else(|| io::Error::other("invalid pointer"))?;
            if row >= rows || fixture_ip(row) != address {
                return Err(io::Error::other("fixture rejected a mismatching pointer").into());
            }
        }
        let query_elapsed = query_started.elapsed();
        let expected = (0..rows).filter(|row| fixture_ip(*row) == address).count();
        if expected != seen.0 {
            return Err(io::Error::other("literal parity failed").into());
        }
        println!(
            "matches={} rows_verified={} query_fixture_check_ms={:.3}",
            seen.0,
            seen.1.len(),
            query_elapsed.as_secs_f64() * 1000.0
        );
    }
    Ok(())
}
