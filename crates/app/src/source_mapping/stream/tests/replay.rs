use super::*;
use irmind_domain::{ParserSelectionMode, SourceManifestV1, SourceManifestV2};

fn input_set(rows: &[Tainted<SourceRecordV1>]) -> irmind_domain::SourceRecordSetV1 {
    let reference = SourceReferenceV1::file("logs/record.json").unwrap();
    let cancel = CancellationToken::new();
    let catalog = MappingCatalog::freeze(vec![Arc::new(Decoder)], vec![]).unwrap();
    let mut acc = accumulator(&reference, &cancel, &catalog);
    let mut spool = Cursor::new(Vec::new());
    for row in rows {
        acc.accept(row, &mut spool).unwrap();
    }
    let decoded = acc.finish(&mut spool, &report(rows.len())).unwrap();
    decoded
        .bind_manifest(&manifest("logs/record.json", 0))
        .unwrap()
}

fn manifest(location: &str, rejected_records: u64) -> SourceManifestV2 {
    SourceManifestV2 {
        source: SourceManifestV1 {
            source: location.into(),
            size: 100,
            modified_unix_seconds: None,
            version: None,
            provider_checksum: None,
            sha256: EvidenceHash::from_bytes([7; 32]),
            copied: false,
        },
        parser_id: "parser-json".into(),
        parser_version: "json-source-v1".into(),
        confidence: 90,
        selection: ParserSelectionMode::Automatic,
        timestamp_context: None,
        cluster_context: None,
        rejected_records,
        rejected_sample: vec![],
    }
}

fn metadata<'a>(
    reference: &'a SourceReferenceV1,
    cancel: &'a CancellationToken,
) -> SourceMetadata<'a> {
    SourceMetadata {
        source: reference,
        evidence_hash: [7; 32],
        time_context: None,
        cluster_context: None,
        cancel,
    }
}
#[test]
fn replay_matches_the_existing_signed_commitment_without_a_mapping_or_spool() {
    let rows = [record(0, 0), record(1, 20)];
    let set = input_set(&rows);
    assert_eq!(
        set.records_commitment().as_str(),
        "3b638075f7dbb44fb45bea6ecd6fe8ee0b0c21628eca1e9bd9f9e462baf12a4a"
    );
    let cancel = CancellationToken::new();
    let mut replay =
        SourceRecordReplay::new(&set, metadata(set.reference(), &cancel), 100, 1).unwrap();
    for row in &rows {
        replay.accept(row).unwrap();
    }
    assert_eq!(replay.finish(&report(2)).unwrap(), rows[1]);
}
#[test]
fn the_full_set_is_checked_even_when_the_requested_record_is_unchanged() {
    let rows = [record(0, 0), record(1, 20)];
    let set = input_set(&rows);
    let cancel = CancellationToken::new();
    for changed in 0..4 {
        let mut replay =
            SourceRecordReplay::new(&set, metadata(set.reference(), &cancel), 100, 0).unwrap();
        replay.accept(&rows[0]).unwrap();
        if changed != 0 {
            replay
                .accept(&record(1, if changed == 1 { 21 } else { 20 }))
                .unwrap();
        }
        let mut summary = report(if changed == 0 { 1 } else { 2 });
        if changed == 2 {
            summary.rejected = 1;
        }
        if changed == 3 {
            summary.accepted = 1;
        }
        assert!(replay.finish(&summary).is_err());
    }
}
#[test]
fn replay_rejects_duplicate_order_provenance_and_frozen_context_changes() {
    let rows = [record(0, 0), record(1, 20)];
    let set = input_set(&rows);
    let cancel = CancellationToken::new();
    let mut replay =
        SourceRecordReplay::new(&set, metadata(set.reference(), &cancel), 100, 1).unwrap();
    replay.accept(&rows[0]).unwrap();
    assert!(replay.accept(&rows[0]).is_err());
    assert!(replay.accept(&rows[1]).is_err());
    assert!(replay.finish(&report(2)).is_err());
    let mut wrong = metadata(set.reference(), &cancel);
    wrong.evidence_hash = [8; 32];
    assert!(SourceRecordReplay::new(&set, wrong, 100, 0).is_err());
    let time =
        crate::ParserTimeContext::new(2026, 0, true, crate::ParserTimeBasis::Analyst).unwrap();
    let mut wrong = metadata(set.reference(), &cancel);
    wrong.time_context = Some(&time);
    assert!(SourceRecordReplay::new(&set, wrong, 100, 0).is_err());
    assert!(
        SourceRecordReplay::new(&set, metadata(set.reference(), &cancel), 100, 100_000).is_err()
    );
}
#[test]
fn selected_records_are_not_released_after_cancellation_or_outside_the_committed_count() {
    let rows = [record(0, 0), record(1, 20)];
    let set = input_set(&rows);
    let cancel = CancellationToken::new();
    assert!(SourceRecordReplay::new(&set, metadata(set.reference(), &cancel), 100, 2).is_err());
    let mut replay =
        SourceRecordReplay::new(&set, metadata(set.reference(), &cancel), 100, 0).unwrap();
    for row in &rows {
        replay.accept(row).unwrap();
    }
    cancel.cancel();
    assert!(matches!(
        replay.finish(&report(2)),
        Err(AppError::Cancelled)
    ));
}

#[test]
fn the_exact_record_above_the_old_limit_is_returned_after_verifying_all_records() {
    let count = 100_002;
    let rows = (0..count)
        .map(|ordinal| record(ordinal, 0))
        .collect::<Vec<_>>();
    let set = input_set(&rows);
    let cancel = CancellationToken::new();
    let mut replay =
        SourceRecordReplay::new(&set, metadata(set.reference(), &cancel), 100, 100_000).unwrap();
    for row in &rows {
        replay.accept(row).unwrap();
    }
    assert_eq!(replay.finish(&report(rows.len())).unwrap(), rows[100_000]);
    assert!(SourceRecordReplay::new(&set, metadata(set.reference(), &cancel), 100, count).is_err());
}

#[test]
fn rejected_provider_rows_count_towards_the_ordinal_bound_but_file_rejections_do_not() {
    let source = manifest("synthetic.json", 3);
    for (kind, limit) in [(SourceKind::File, 2), (SourceKind::ToolResult, 5)] {
        let reference = SourceReferenceV1::try_new(
            &source.source.source,
            kind,
            (kind == SourceKind::ToolResult).then(|| EvidenceHash::from_bytes([1; 32])),
        )
        .unwrap();
        let set = irmind_domain::SourceRecordSetV1::from_manifest(
            &source,
            reference,
            vec![SourceFormatIdentityV1::try_new("json", "source-json-v1").unwrap()],
            2,
            EvidenceHash::from_bytes([0; 32]),
        )
        .unwrap();
        assert_eq!(record_ordinal_limit(&set), Some(limit));
    }
}
