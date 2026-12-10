//! Check the deferred source binding on a disposable bounded fixture.
use super::*;
use irmind_domain::{EventOrigin, EvidenceHash, SourceRecordV1};
use std::io::Write as _;

const GZIP: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../testkit/fixtures/common/cloudtrail-delivery.json.gz"
));
const MAX_FIXTURE_SPOOL: usize = 1024 * 1024;

fn capture(compressed: &[u8], digest: [u8; 32]) -> (CapturedDecode, Vec<SourceRecordV1>) {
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
    let mut rows = Vec::new();
    let mut retained = 0usize;
    let captured = decode_reader_capture(
        &mut input,
        &irmind_mod_parser_json::JsonSourceDecoder,
        metadata,
        &mut |source| {
            if let Some(source) = source {
                source.inspect(|row| {
                    retained += row.retained_bytes();
                    assert!(retained <= MAX_FIXTURE_SPOOL);
                    rows.push(row.clone());
                });
            }
            Ok(())
        },
    )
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
    let (capture_once, provisional) = capture(GZIP, [0; 32]);
    let (reference, prehashed) = capture(GZIP, digest);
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
