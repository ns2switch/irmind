use super::*;
use irmind_app::{
    CancellationToken, SourceDecoder,
    source_mapping::{SourceInput, SourceMetadata, SourceReferenceV1},
};
use irmind_domain::{CommonField, CommonValue, EntityRole, EventOutcome};
use irmind_mod_parser_s3_access::S3AccessSourceDecoder;
use std::sync::Arc;

const LOG: &[u8] = include_bytes!("../../../testkit/fixtures/parser-s3-access/source/access.log");

#[test]
fn s3_mapping_preserves_status_and_measures_response_bytes_independently_of_object_size() {
    let mapper = Arc::new(S3AccessMapping::new().unwrap());
    irmind_testkit::run_source_mapping_contract(
        Arc::new(S3AccessSourceDecoder),
        mapper.clone(),
        "access.log",
        LOG,
        3,
    )
    .unwrap();
    let source = SourceReferenceV1::file("access.log").unwrap();
    let cancel = CancellationToken::new();
    let mut rows = Vec::new();
    S3AccessSourceDecoder
        .decode_reader(
            SourceInput {
                metadata: SourceMetadata {
                    source: &source,
                    evidence_hash: irmind_app::sha256(LOG),
                    time_context: None,
                    cluster_context: None,
                    cancel: &cancel,
                },
                reader: &mut &LOG[..],
            },
            &mut |record| {
                record.inspect(|row| rows.push(mapper.map(row).unwrap().into_record()));
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(rows[0].common.event().outcome(), EventOutcome::Success);
    assert_eq!(rows[1].common.event().outcome(), EventOutcome::Failure);
    assert_eq!(rows[2].common.event().outcome(), EventOutcome::Unknown);
    assert_eq!(
        rows[1].common.context().get(CommonField::HttpResponseBytes),
        Some(&CommonValue::Unsigned(200))
    );
    assert!(
        rows[0]
            .common
            .observations()
            .values()
            .iter()
            .any(|reference| reference.role() == EntityRole::Target
                && reference.entity().value() == "synthetic-archive")
    );
    assert!(rows[2].indexed.record.text.contains("REST.FUTURE.EXAMPLE"));
}

#[test]
fn malformed_optional_values_preserve_other_fields_and_the_header() {
    use irmind_mapping_contracts::source_mapping::{MappingDiagnostic, SourceNumber, SourceValue};

    let mapper = S3AccessMapping::new().unwrap();
    let retired = S3AccessMapping::retired().unwrap();
    assert_ne!(mapper.manifest().identity(), retired.manifest().identity());
    assert_eq!(
        mapper.manifest().selectors(),
        retired.manifest().selectors()
    );
    let source = SourceReferenceV1::file("access.log").unwrap();
    let cancel = CancellationToken::new();
    let mut baseline = None;
    S3AccessSourceDecoder
        .decode_reader(
            SourceInput {
                metadata: SourceMetadata {
                    source: &source,
                    evidence_hash: irmind_app::sha256(LOG),
                    time_context: None,
                    cluster_context: None,
                    cancel: &cancel,
                },
                reader: &mut &LOG[..],
            },
            &mut |record| {
                if baseline.is_none() {
                    record.inspect(|row| baseline = Some(row.clone()));
                }
                Ok(())
            },
        )
        .unwrap();
    let baseline = baseline.unwrap();
    use irmind_app::modules::ModuleRegistry;
    use irmind_domain::{MappingInputRefV1, MappingProfileV1, MappingSnapshotRefV1};

    let expected = retired.map(&baseline).unwrap().into_record().common;
    let previous = retired.manifest().snapshot().unwrap().reference().unwrap();
    let mut registry = ModuleRegistry::new();
    registry
        .add_source_decoder(Arc::new(S3AccessSourceDecoder))
        .unwrap();
    registry
        .add_source_mapper(Arc::new(S3AccessMapping::new().unwrap()))
        .unwrap();
    registry.add_retired_bundled_mapper(Arc::new(retired));
    let current = registry.mapping_catalog().unwrap();
    assert_eq!(current.snapshots().unwrap().len(), 1);
    let input = MappingInputRefV1::try_new(
        baseline.origin().source().clone(),
        irmind_domain::EvidenceHash::from_bytes([1; 32]),
        1,
    )
    .unwrap();
    let signed_profile =
        MappingProfileV1::try_new(vec![input.clone()], vec![previous.clone()]).unwrap();
    let historical = current.frozen_for_profile(&signed_profile).unwrap();
    assert_eq!(
        historical.map(&baseline).unwrap().0.as_ref(),
        Some(previous.mapping())
    );
    let forged = MappingSnapshotRefV1::try_new(
        previous.mapping().clone(),
        irmind_domain::EvidenceHash::from_bytes([2; 32]),
    );
    let invalid_profile = MappingProfileV1::try_new(vec![input], vec![forged]).unwrap();
    assert!(current.frozen_for_profile(&invalid_profile).is_err());
    assert_eq!(
        expected,
        mapper.map(&baseline).unwrap().into_record().common
    );
    for name in [
        "remote_ip",
        "requester",
        "request_method",
        "key",
        "user_agent",
        "host_header",
        "bytes_sent",
    ] {
        for value in [
            SourceValue::Text("x".repeat(9000)),
            SourceValue::Text("value\0".into()),
            SourceValue::Number(SourceNumber::try_new("-1").unwrap()),
            SourceValue::object(vec![("unexpected".into(), SourceValue::Null)]).unwrap(),
            SourceValue::Array(vec![SourceValue::Null]),
            SourceValue::Null,
        ] {
            let SourceValue::Object(mut fields) = baseline.fields().clone() else {
                panic!("S3 source fields must be an object");
            };
            let null_value = matches!(value, SourceValue::Null);
            fields.insert(name.into(), value);
            let record = SourceRecordV1::try_from_source(
                baseline.origin().clone(),
                baseline.reference().clone(),
                baseline.timestamp(),
                baseline.format().clone(),
                SourceValue::Object(fields),
                baseline.annotations().clone(),
            )
            .unwrap();
            let output = mapper.map(&record).unwrap();
            assert_eq!(output.record().common.event(), expected.event(), "{name}");
            assert_eq!(
                output
                    .record()
                    .common
                    .context()
                    .get(CommonField::IrmindResourceId),
                expected.context().get(CommonField::IrmindResourceId),
                "{name}",
            );
            if !null_value && name == "remote_ip" {
                assert!(
                    historical
                        .map(&record)
                        .unwrap()
                        .1
                        .record()
                        .common
                        .event()
                        .action()
                        .is_none()
                );
            }
            if !null_value {
                assert!(
                    output
                        .diagnostics()
                        .contains(&MappingDiagnostic::UnsupportedValue),
                    "{name}",
                );
            }
        }
    }
}
