use super::*;
use irmind_app::{
    CancellationToken, SourceDecoder,
    source_mapping::{SourceInput, SourceMetadata, SourceReferenceV1},
};
use irmind_domain::{EventOutcome, IndexedTime};
use std::sync::Arc;
const MODERN:&[u8]=b"<34>1 2026-11-01T00:00:00.123456789Z synthetic-host app 42 ID47 - synthetic message\n<34>1 2026-11-01T00:00:01Z synthetic-host app 43 ID48 - second synthetic message\n";
fn sources(bytes: &[u8]) -> (irmind_app::ParseReport, Vec<SourceRecordV1>) {
    let source = SourceReferenceV1::file("synthetic.log").unwrap();
    let cancel = CancellationToken::new();
    let mut rows = Vec::new();
    let report = irmind_mod_parser_syslog::SyslogSourceDecoder
        .decode_reader(
            SourceInput {
                metadata: SourceMetadata {
                    source: &source,
                    evidence_hash: irmind_app::sha256(bytes),
                    time_context: None,
                    cluster_context: None,
                    cancel: &cancel,
                },
                reader: &mut std::io::Cursor::new(bytes),
            },
            &mut |row| {
                row.inspect(|r| rows.push(r.clone()));
                Ok(())
            },
        )
        .unwrap();
    (report, rows)
}
#[test]
fn shared_contract_covers_determinism_parallelism_taint_and_cancellation() {
    irmind_testkit::run_source_mapping_contract(
        Arc::new(irmind_mod_parser_syslog::SyslogSourceDecoder),
        Arc::new(SyslogExtractionMapping::new().unwrap()),
        "synthetic.log",
        MODERN,
        2,
    )
    .unwrap();
}
#[test]
fn old_search_aliases_survive_without_inferring_categories_or_roles() {
    let (_, rows) = sources(MODERN);
    let mapper = SyslogExtractionMapping::new().unwrap();
    for source in &rows {
        let out = mapper.map(source).unwrap();
        assert!(
            out.record()
                .indexed
                .record
                .entities
                .contains(&("host".into(), "synthetic-host".into()))
        );
        assert_eq!(out.record().indexed.record.event, "app");
        assert_eq!(out.record().indexed.time, source.timestamp());
        assert_eq!(out.record().common.event().outcome(), EventOutcome::Unknown);
        assert!(out.record().common.observations().values().is_empty());
    }
}
#[test]
fn missing_timestamp_and_nil_headers_remain_absent() {
    let (_, rows) = sources(b"<34>1 - - - - - - synthetic only\n");
    let mapped = SyslogExtractionMapping::new()
        .unwrap()
        .map(&rows[0])
        .unwrap();
    assert!(mapped.record().indexed.time.is_none());
    assert!(mapped.record().indexed.record.entities.is_empty());
    assert_eq!(mapped.record().indexed.record.event, "syslog");
    assert!(
        rows[0]
            .fields()
            .field("timestamp")
            .unwrap()
            .as_text()
            .is_some()
    );
}
#[test]
fn numeric_offset_is_preserved_as_an_instant_not_a_wall_clock_guess() {
    let (_, rows) = sources(b"<34>1 2026-11-01T01:02:03.123456+01:00 host app 42 - - synthetic\n");
    assert_eq!(
        rows[0].timestamp(),
        Some(IndexedTime::from_rfc3339("2026-11-01T00:02:03.123456Z", false).unwrap())
    );
}

#[test]
fn rsyslog_file_has_neither_facility_nor_severity() {
    let (report, rows) =
        sources(b"2026-11-01T02:03:04.123456+02:00 sample-host kernel[42]: synthetic message\n");
    assert_eq!((report.accepted, report.rejected), (1, 0));
    let mapped = SyslogExtractionMapping::new()
        .unwrap()
        .map(&rows[0])
        .unwrap();
    let record = &mapped.record().indexed.record;
    assert_eq!(record.event, "kernel");
    assert!(record.text.contains(r#""host":"sample-host""#));
    assert!(record.text.contains(r#""pid":"42""#));
    for field in ["pri", "facility", "severity"] {
        assert!(!record.text.contains(&format!("\"{field}\":")));
    }
    assert_eq!(
        mapped.record().common.event().outcome(),
        EventOutcome::Unknown
    );
}
