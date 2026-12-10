//! Check the deferred source binding on a disposable bounded fixture.
use super::*;
use irmind_domain::{EventOrigin, EvidenceHash, SourceRecordV1};
use std::io::Write as _;

const GZIP: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../testkit/fixtures/common/cloudtrail-delivery.json.gz"
));
const MAX_FIXTURE_SPOOL: usize = 1024 * 1024;

fn capture(
    compressed: &[u8],
    digest: [u8; 32],
    accept: impl FnMut(&SourceRecordV1) -> Result<(), AppError>,
) -> Result<CapturedDecode, AppError> {
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(compressed).unwrap();
    file.rewind().unwrap();
    capture_file(&mut file, compressed, digest, accept)
}

fn capture_file(
    file: &mut std::fs::File,
    sample: &[u8],
    digest: [u8; 32],
    mut accept: impl FnMut(&SourceRecordV1) -> Result<(), AppError>,
) -> Result<CapturedDecode, AppError> {
    let size = file.metadata().map_err(storage)?.len();
    let cancel = irmind_app::CancellationToken::new();
    let provisional_hash = EvidenceHash::from_bytes(digest);
    let reference = SourceReferenceV1::file("synthetic.json.gz").unwrap();
    let metadata = SourceMetadata {
        source: &reference,
        evidence_hash: digest,
        time_context: None,
        cluster_context: None,
        cancel: &cancel,
    };
    let mut input = VerifiedInput {
        source: file,
        sample,
        relative_path: reference.reference(),
        parser: &irmind_mod_parser_json::JsonParser,
        hash: metadata.evidence_hash,
        hash_value: &provisional_hash,
        size,
        cancel: &cancel,
        decode_budget: irmind_app::source_mapping::DecodeBudget::sequential(),
    };
    decode_reader_capture(
        &mut input,
        &irmind_mod_parser_json::JsonSourceDecoder,
        metadata,
        &mut |source| {
            if let Some(source) = source {
                let mut result = Ok(());
                source.inspect(|row| result = accept(row));
                return result;
            }
            Ok(())
        },
    )
}

#[test]
#[ignore = "explicit release benchmark on a generated synthetic volume profile"]
fn cloudtrail_reserved_replay_volume() {
    use std::{path::Path, time::Instant};

    fn deliveries(root: &Path, output: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(root).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                deliveries(&entry.path(), output);
            } else if entry.path().extension().is_some_and(|ext| ext == "gz") {
                output.push(entry.path());
            }
        }
    }

    let root = std::env::var_os("IRMIND_BENCH_CLOUDTRAIL_ROOT").unwrap();
    let root = Path::new(&root);
    let mut inputs = Vec::new();
    deliveries(root, &mut inputs);
    inputs.sort_unstable();
    assert!(!inputs.is_empty());
    let scratch = tempfile::tempdir_in(root.parent().unwrap()).unwrap();
    let quota = super::capture_spool::CaptureQuota::new(
        scratch.path().to_owned(),
        512 * 1024 * 1024,
        1024 * 1024 * 1024,
    );
    let reference = SourceReferenceV1::file("synthetic.json.gz").unwrap();
    let mut expected = Vec::new();
    let mode_selector = std::env::var("IRMIND_BENCH_CLOUDTRAIL_MODE").ok();
    for mode in ["decode", "replay", "compressed"] {
        if mode_selector
            .as_deref()
            .is_some_and(|selected| selected != mode)
        {
            continue;
        }
        for trial in 1..=3 {
            let start = Instant::now();
            let (mut original_bytes, mut spool_bytes, mut rows, mut max_spool) = (0, 0, 0, 0);
            for (position, path) in inputs.iter().enumerate() {
                let mut file = std::fs::File::open(path).unwrap();
                let captured = if mode == "replay" {
                    let mut spool = quota.create().unwrap();
                    let captured = capture_file(&mut file, &[], [0; 32], |row| {
                        spool.append(&super::deferred_json::encode(row)?)
                    })
                    .unwrap();
                    let stored = spool.finish().unwrap();
                    spool_bytes += stored.size;
                    max_spool = max_spool.max(stored.size);
                    let digest = EvidenceHash::from_bytes(captured.sha256);
                    let mut row = 0u64;
                    stored
                        .replay(|bytes| {
                            let restored =
                                super::deferred_json::decode(bytes, &reference, &digest, row)?;
                            std::hint::black_box(restored);
                            row += 1;
                            Ok(())
                        })
                        .unwrap();
                    assert_eq!(row, captured.report.accepted as u64);
                    captured
                } else if mode == "compressed" {
                    use irmind_fs::SourceFileSnapshot;

                    let before = SourceFileSnapshot::capture(&file).unwrap();
                    let mut staged = quota.stage().unwrap();
                    let mut original = HashingReader::new(&mut file);
                    let committed_size = std::io::copy(&mut original, &mut staged).unwrap();
                    let committed_digest = original.finish();
                    assert_eq!(before, SourceFileSnapshot::capture(&file).unwrap());
                    let captured =
                        capture_file(staged.read_handle().unwrap(), &[], committed_digest, |_| {
                            Ok(())
                        })
                        .unwrap();
                    assert_eq!(
                        (captured.sha256, captured.size),
                        (committed_digest, committed_size)
                    );
                    spool_bytes += committed_size;
                    max_spool = max_spool.max(committed_size);
                    captured
                } else {
                    capture_file(&mut file, &[], [0; 32], |_| Ok(())).unwrap()
                };
                let proof = (captured.sha256, captured.report.accepted);
                if trial == 1 && position >= expected.len() {
                    expected.push(proof);
                } else {
                    assert_eq!(proof, expected[position]);
                }
                original_bytes += captured.size;
                rows += captured.report.accepted;
            }
            println!(
                "CAPTURE_VOLUME mode={mode} trial={trial} files={} original_bytes={original_bytes} spool_bytes={spool_bytes} max_spool={max_spool} rows={rows} seconds={:.3}",
                inputs.len(),
                start.elapsed().as_secs_f64()
            );
        }
    }
}

fn fixture_rows(digest: [u8; 32]) -> (CapturedDecode, Vec<SourceRecordV1>) {
    let mut rows = Vec::new();
    let mut retained = 0usize;
    let captured = capture(GZIP, digest, |row| {
        retained += row.retained_bytes();
        assert!(retained <= MAX_FIXTURE_SPOOL);
        rows.push(row.clone());
        Ok(())
    })
    .unwrap();
    (captured, rows)
}

fn canonical(row: &SourceRecordV1) -> Vec<u8> {
    let mut bytes = Vec::new();
    row.feed_canonical(&mut |piece| bytes.extend_from_slice(piece));
    bytes
}

fn with_fixture_hash(row: &SourceRecordV1, source: EvidenceHash) -> SourceRecordV1 {
    let origin = row.origin();
    assert!(row.cluster_identity().is_none());
    SourceRecordV1::try_from_source(
        EventOrigin::try_new(
            source,
            origin.record(),
            origin.offset(),
            origin.parser(),
            origin.parser_version(),
        )
        .unwrap(),
        row.reference().clone(),
        row.timestamp(),
        row.format().clone(),
        row.fields().clone(),
        row.annotations().clone(),
    )
    .unwrap()
}

#[test]
fn provisional_cloudtrail_records_keep_canonical_bytes_after_binding() {
    let digest = irmind_app::sha256(GZIP);
    let hash = EvidenceHash::from_bytes(digest);
    let (capture_once, provisional) = fixture_rows([0; 32]);
    let (reference, prehashed) = fixture_rows(digest);
    assert_eq!(capture_once.sha256, digest);
    assert_eq!(capture_once.size, GZIP.len() as u64);
    assert_eq!(capture_once.report.accepted, reference.report.accepted);
    assert_eq!(capture_once.report.rejected, reference.report.rejected);
    assert!(!provisional.is_empty());
    assert_eq!(provisional.len(), prehashed.len());
    for (row, old) in provisional.iter().zip(prehashed) {
        assert_eq!(
            canonical(&with_fixture_hash(row, hash.clone())),
            canonical(&old)
        );
    }
}

#[test]
fn a_late_cloudtrail_crc_error_cannot_finalize_an_acquisition() {
    // A compact fixture that expands to more than a decoder buffer. Once
    // row callbacks begin, only the trailer CRC is changed.
    let mut compressed = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testkit/fixtures/common/cloudtrail-delivery-repeat.json.gz"
    ))
    .to_vec();
    let crc = compressed.len() - 8;
    compressed[crc] ^= 1;
    let mut staged = 0;
    let capture = capture(&compressed, [0; 32], |_| {
        staged += 1;
        Ok(())
    });
    assert!(staged > 0);
    assert!(matches!(capture, Err(AppError::SourceFailure(source))
        if source.reason() == irmind_app::SourceFailureReason::Format));
}

#[test]
fn cloudtrail_capture_reserves_a_private_spool_before_accepting_each_extent() {
    use super::capture_spool::CaptureQuota;
    let root = tempfile::tempdir().unwrap();
    let pool = CaptureQuota::new(root.path().to_owned(), 8 * 1024 * 1024, 1024 * 1024);
    let mut spool = pool.create().unwrap();
    let captured = capture(GZIP, [0; 32], |row| {
        spool.append(&super::deferred_json::encode(row)?)
    })
    .unwrap();
    assert_eq!(captured.sha256, irmind_app::sha256(GZIP));
    let digest = EvidenceHash::from_bytes(captured.sha256);
    let expected = fixture_rows(captured.sha256).1;
    let source = expected[0].reference();
    let stored = spool.finish().unwrap();
    let mut replayed = 0;
    let rows = stored
        .replay(|bytes| {
            let record = super::deferred_json::decode(bytes, source, &digest, replayed as u64)?;
            assert_eq!(canonical(&record), canonical(&expected[replayed]));
            replayed += 1;
            Ok(())
        })
        .unwrap();
    assert_eq!(rows, captured.report.accepted as u64);
    assert_eq!(replayed, expected.len());
}

#[test]
fn deferred_json_keeps_timestamp_precision_and_exact_number_lexemes() {
    // Two records: one uses a UTC offset, nanoseconds and an exponent with
    // trailing zeroes. The other has no source timestamp.
    let compressed = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testkit/fixtures/common/cloudtrail-deferred-precision.json.gz"
    ));
    let mut frames = Vec::new();
    let captured = capture(compressed, [0; 32], |row| {
        frames.push(super::deferred_json::encode(row)?);
        Ok(())
    })
    .unwrap();
    let mut ordinary = Vec::new();
    capture(compressed, captured.sha256, |row| {
        ordinary.push(row.clone());
        Ok(())
    })
    .unwrap();
    assert_eq!(frames.len(), 2);
    assert_eq!(ordinary.len(), 2);
    let digest = EvidenceHash::from_bytes(captured.sha256);
    for (number, (frame, old)) in frames.iter().zip(ordinary).enumerate() {
        let row =
            super::deferred_json::decode(frame, old.reference(), &digest, number as u64).unwrap();
        assert_eq!(canonical(&row), canonical(&old));
        assert!(
            super::deferred_json::decode(frame, old.reference(), &digest, number as u64 + 1)
                .is_err()
        );
    }
}
