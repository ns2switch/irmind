use super::*;
use irmind_domain::{
    Actor, AuditEventKind, EvidenceHash, ParserSelectionMode, SourceManifestV1, SourceManifestV2,
};
fn entry(kind: AuditEventKind, payload: String) -> SignedEntry {
    SignedEntry {
        seq: 1,
        case_id: "11111111-1111-1111-1111-111111111111".into(),
        at: 0,
        actor: Actor::Analyst,
        origin: "system".into(),
        kind,
        payload,
        evidence: None,
        prev: [0; 32],
        hash: [0; 32],
        sig: Vec::new(),
        public_key: Vec::new(),
    }
}
fn hash(digit: &str) -> EvidenceHash {
    EvidenceHash::parse(&digit.repeat(64)).unwrap()
}
fn source(name: &str, hash: EvidenceHash) -> SourceManifestV1 {
    SourceManifestV1 {
        source: name.into(),
        sha256: hash,
        size: 1,
        modified_unix_seconds: None,
        version: None,
        provider_checksum: None,
        copied: false,
    }
}
mod scale;

mod mapped;

#[test]
fn evtx_empty_receipt_requires_exact_signed_manifest_and_no_rowset() {
    let manifest = SourceManifestV2 {
        source: SourceManifestV1 {
            size: 69_632,
            ..source("empty.evtx", hash("a"))
        },
        parser_id: "parser-evtx".into(),
        parser_version: "evtx-source-v1".into(),
        confidence: 90,
        selection: ParserSelectionMode::Automatic,
        timestamp_context: None,
        cluster_context: None,
        rejected_records: 0,
        rejected_sample: vec![],
    };
    let receipt = irmind_domain::EvtxIngestSummaryV1::from_manifest(
        &manifest,
        irmind_domain::EvtxRecoveryCounts {
            flags: 0,
            header_crc_valid: true,
            valid_chunks: 0,
            unallocated_chunks: 1,
            rejected_chunks: 0,
            truncated_tail: false,
        },
        0,
    )
    .unwrap();
    let source_entry = entry(AuditEventKind::SourceManifestV2, manifest.encode().unwrap());
    let receipt_entry = entry(
        AuditEventKind::EvtxIngestSummaryV1,
        receipt.encode().unwrap(),
    );
    assert!(artifact_catalog(std::slice::from_ref(&source_entry)).is_err());
    assert_eq!(
        artifact_catalog(&[source_entry.clone(), receipt_entry.clone()])
            .unwrap()
            .all
            .len(),
        0
    );
    assert!(
        artifact_catalog(&[source_entry.clone(), receipt_entry.clone(), receipt_entry]).is_err()
    );
    let mut forged = receipt;
    forged.retained_records = 1;
    assert!(
        artifact_catalog(&[
            source_entry.clone(),
            entry(
                AuditEventKind::EvtxIngestSummaryV1,
                forged.encode().unwrap()
            )
        ])
        .is_err()
    );
    forged.retained_records = 0;
    forged.unallocated_chunks = 2;
    assert!(
        artifact_catalog(&[
            source_entry,
            entry(
                AuditEventKind::EvtxIngestSummaryV1,
                forged.encode().unwrap()
            )
        ])
        .is_err()
    );
}
