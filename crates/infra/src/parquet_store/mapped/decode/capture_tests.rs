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
    mut accept: impl FnMut(&SourceRecordV1) -> Result<(), AppError>,
) -> Result<CapturedDecode, AppError> {
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(compressed).unwrap();
    file.rewind().unwrap();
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
        source: &mut file,
        sample: compressed,
        relative_path: reference.reference(),
        parser: &irmind_mod_parser_json::JsonParser,
        hash: metadata.evidence_hash,
        hash_value: &provisional_hash,
        size: compressed.len() as u64,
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
