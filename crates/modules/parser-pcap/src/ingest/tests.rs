#![allow(clippy::unwrap_used)]
use super::*;
use irmind_app::{
    CancellationToken, sha256,
    source_mapping::{SourceMetadata, SourceReferenceV1, json::render_source_fields},
};

const TWO_MEMBERS: &[u8] = &[
    31, 139, 8, 0, 0, 0, 0, 0, 0, 255, 1, 24, 0, 231, 255, 212, 195, 178, 161, 2, 0, 4, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 255, 255, 0, 0, 1, 0, 0, 0, 225, 215, 161, 17, 24, 0, 0, 0, 31, 139, 8, 0, 0, 0,
    0, 0, 0, 255, 1, 58, 0, 197, 255, 17, 0, 0, 0, 123, 0, 0, 0, 42, 0, 0, 0, 42, 0, 0, 0, 2, 0, 0,
    0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0, 69, 0, 0, 28, 0, 1, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 198, 51,
    100, 2, 48, 57, 0, 53, 0, 8, 0, 0, 70, 236, 107, 234, 58, 0, 0, 0,
];

#[test]
fn gzip_packet_citations_retain_only_the_decoded_offset() {
    let cancel = CancellationToken::new();
    let source = SourceReferenceV1::file("capture.without-extension").unwrap();
    let hash = sha256(TWO_MEMBERS);
    let budget = PcapSourceDecoder
        .packet_source_budget(&mut &TWO_MEMBERS[..], &cancel)
        .unwrap();
    let ceiling = budget.decoded_bytes();
    assert_eq!(
        budget.profile(),
        NormalizedExpansionProfile::PcapPackets {
            packets: 1,
            row_bytes: 2624,
            date_partitions: 1,
            needs_sort: false
        }
    );
    assert!(
        PcapParser
            .detect("capture.without-extension", TWO_MEMBERS)
            .is_some()
    );
    assert_eq!(ceiling, 82);
    let meta = SourceMetadata {
        source: &source,
        evidence_hash: hash,
        time_context: None,
        cluster_context: None,
        cancel: &cancel,
    };
    let mut input = TWO_MEMBERS;
    let mut rows = Vec::new();
    let report = PcapSourceDecoder
        .decode_with_budget(
            DecodeInput::Reader(SourceInput {
                metadata: meta,
                reader: &mut input,
            }),
            DecodeBudget::sequential().with_decoded_byte_ceiling(Some(ceiling)),
            &mut |row| {
                rows.push(row);
                Ok(())
            },
        )
        .unwrap();
    assert_eq!((report.accepted, report.rejected), (1, 0));
    rows[0].inspect(|record| {
        assert_eq!(
            record.origin().source(),
            &irmind_domain::EvidenceHash::from_bytes(hash)
        );
        assert_eq!(record.origin().record(), 0);
        assert_eq!(record.origin().offset(), None);
        let text = render_source_fields(record.fields()).unwrap();
        assert!(
            text.contains("\"decoded_offset\":\"0x00000000_00000018\""),
            "{text}"
        );
        assert!(!text.contains("payload"));
    });

    assert!(matches!(
        PcapSourceDecoder.decode_with_budget(
            DecodeInput::Reader(SourceInput {
                metadata: meta,
                reader: &mut &TWO_MEMBERS[..]
            }),
            DecodeBudget::sequential().with_decoded_byte_ceiling(Some(ceiling - 1)),
            &mut |_| Ok(()),
        ),
        Err(AppError::Fixed(FixedAppError::SourceLimit)),
    ));
}

#[test]
fn gzip_crc_and_trailer_are_verified_in_the_streaming_preflight() {
    let cancel = CancellationToken::new();
    let cut = &TWO_MEMBERS[..TWO_MEMBERS.len() - 3];
    assert!(matches!(
        PcapSourceDecoder.packet_source_budget(&mut &cut[..], &cancel),
        Err(AppError::Fixed(FixedAppError::SourceFormat))
    ));
    let mut wrong_crc = TWO_MEMBERS.to_vec();
    let crc = wrong_crc.len() - 8;
    wrong_crc[crc] ^= 1;
    assert!(matches!(
        PcapSourceDecoder.packet_source_budget(&mut &wrong_crc[..], &cancel),
        Err(AppError::Fixed(FixedAppError::SourceFormat))
    ));
}

#[test]
fn a_changed_packet_count_stops_before_emitting_the_extra_packet() {
    let cancel = CancellationToken::new();
    let source = SourceReferenceV1::file("capture").unwrap();
    let meta = SourceMetadata {
        source: &source,
        evidence_hash: sha256(TWO_MEMBERS),
        time_context: None,
        cluster_context: None,
        cancel: &cancel,
    };
    let budget = DecodeBudget::sequential()
        .with_decoded_byte_ceiling(Some(82))
        .with_packet_ceiling(Some(0));
    let mut emitted = false;
    assert!(matches!(
        PcapSourceDecoder.decode_with_budget(
            DecodeInput::Reader(SourceInput {
                metadata: meta,
                reader: &mut &TWO_MEMBERS[..]
            }),
            budget,
            &mut |_| {
                emitted = true;
                Ok(())
            },
        ),
        Err(AppError::Fixed(FixedAppError::SourceLimit))
    ));
    assert!(!emitted);
}
