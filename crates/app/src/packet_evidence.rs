//! Packet originals remain available to custody verification and offline decoding.
use crate::{AppError, SignedEntry};
use irmind_domain::{AuditEventKind, EvidenceHash, SourceManifestV2};
use std::collections::BTreeSet;

pub fn original_hashes(entries: &[SignedEntry]) -> Result<BTreeSet<EvidenceHash>, AppError> {
    let mut originals = BTreeSet::new();
    for entry in entries
        .iter()
        .filter(|entry| entry.kind == AuditEventKind::SourceManifestV2)
    {
        let manifest = SourceManifestV2::decode(&entry.payload)
            .map_err(|_| AppError::InvalidChain(entry.seq))?;
        if manifest.parser_id == "parser-pcap" {
            originals.insert(manifest.source.sha256);
        }
    }
    Ok(originals)
}
