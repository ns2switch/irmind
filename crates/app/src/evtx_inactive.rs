//! Signed continuations to a fixed-size EVTX ingest summary. Physical ranges
//! are expressed in whole slots, with an exclusive end relative to byte 4096.
use crate::{AppError, CancellationToken};
use irmind_domain::EvidenceHash;
use sha2::{Digest, Sha256};
use std::io::{Read, Seek, SeekFrom};

const PREFIX: &str = "irmind-evtx-inactive-slots-v1:";
pub const EVTX_HEADER_BYTES: u64 = 4096;
pub const EVTX_SLOT_BYTES: u64 = 65_536;
const MAX_BATCH_RANGES: usize = 2048;
const MAX_SLOTS: u32 = 65_535;

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct EvtxInactiveRange {
    pub start: u32,
    pub end: u32,
    pub sha256: [u8; 32],
}

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct EvtxInactiveBatch {
    pub manifest: String,
    offset: usize,
    total: usize,
    pub ranges: Vec<EvtxInactiveRange>,
}

impl EvtxInactiveBatch {
    pub fn is_extension(payload: &str) -> bool {
        payload.starts_with(PREFIX)
    }

    pub fn decode(payload: &str, seq: u64) -> Result<Self, AppError> {
        let invalid = || AppError::InvalidChain(seq);
        let encoded = payload.strip_prefix(PREFIX).ok_or_else(invalid)?;
        if encoded.len() > crate::case_format::MAX_CASE_ROOT_BYTES - PREFIX.len() {
            return Err(invalid());
        }
        let batch: Self = serde_json::from_str(encoded).map_err(|_| invalid())?;
        EvidenceHash::parse(&batch.manifest).map_err(|_| invalid())?;
        let expected = batch
            .total
            .saturating_sub(batch.offset)
            .min(MAX_BATCH_RANGES);
        if batch.total > MAX_SLOTS as usize
            || !batch.offset.is_multiple_of(MAX_BATCH_RANGES)
            || batch.ranges.is_empty()
            || batch.ranges.len() != expected
            || !ordered(&batch.ranges, MAX_SLOTS)
        {
            return Err(invalid());
        }
        Ok(batch)
    }

    pub(crate) fn encode(
        manifest: &EvidenceHash,
        ranges: &[EvtxInactiveRange],
    ) -> Result<Vec<String>, AppError> {
        if !ordered(ranges, MAX_SLOTS) {
            return Err(AppError::InvalidChain(0));
        }
        ranges
            .chunks(MAX_BATCH_RANGES)
            .enumerate()
            .map(|(index, chunk)| {
                let body = Self {
                    manifest: manifest.as_str().into(),
                    offset: index * MAX_BATCH_RANGES,
                    total: ranges.len(),
                    ranges: chunk.to_vec(),
                };
                let encoded =
                    serde_json::to_string(&body).map_err(|_| AppError::InvalidChain(0))?;
                if encoded.len() + PREFIX.len() > crate::case_format::MAX_CASE_ROOT_BYTES {
                    return Err(AppError::InvalidChain(0));
                }
                Ok(format!("{PREFIX}{encoded}"))
            })
            .collect()
    }
}

fn ordered(ranges: &[EvtxInactiveRange], bound: u32) -> bool {
    ranges
        .iter()
        .all(|range| range.start < range.end && range.end <= bound)
        && ranges.windows(2).all(|pair| pair[0].end < pair[1].start)
}

#[derive(Default)]
pub(crate) struct InactiveSlotReceipts {
    ranges: Vec<EvtxInactiveRange>,
    total: usize,
}
impl InactiveSlotReceipts {
    pub(crate) fn accept(&mut self, batch: EvtxInactiveBatch, seq: u64) -> Result<(), AppError> {
        if batch.offset != self.ranges.len()
            || (self.total != 0 && self.total != batch.total)
            || self
                .ranges
                .last()
                .is_some_and(|last| last.end >= batch.ranges[0].start)
        {
            return Err(AppError::InvalidChain(seq));
        }
        self.total = batch.total;
        self.ranges.extend(batch.ranges);
        Ok(())
    }

    pub(crate) fn verify(
        &self,
        source: &irmind_domain::SourceManifestV2,
        summary: &irmind_domain::EvtxIngestSummaryV1,
    ) -> Result<u32, AppError> {
        let physical = source.source.size.saturating_sub(EVTX_HEADER_BYTES) / EVTX_SLOT_BYTES;
        let slots = self
            .ranges
            .iter()
            .map(|range| range.end - range.start)
            .sum::<u32>();
        if summary.flags & 1 != 0
            || !summary.header_crc_valid
            || summary.valid_chunks == 0
            || self.ranges.len() != self.total
            || slots > summary.unallocated_chunks
            || !ordered(
                &self.ranges,
                u32::try_from(physical).map_err(|_| AppError::InvalidChain(0))?,
            )
        {
            return Err(AppError::InvalidChain(0));
        }
        Ok(slots)
    }
}

/// Activate the new scan during replay only for sources whose authenticated
/// acquisition signed inactive slot ranges. An older receipt uses the legacy
/// physical scan, preserving the original row set and its ordinal sequence.
pub fn signed_partial_sources(
    entries: &[crate::SignedEntry],
) -> Result<std::sync::Arc<std::collections::BTreeSet<[u8; 32]>>, AppError> {
    if !entries.iter().any(|entry| {
        entry.kind == crate::AuditEventKind::EvtxIngestSummaryV1
            && EvtxInactiveBatch::is_extension(&entry.payload)
    }) {
        return Ok(std::sync::Arc::default());
    }
    let mut by_manifest = std::collections::BTreeMap::new();
    let mut hashes = std::collections::BTreeSet::new();
    for entry in entries {
        let invalid = || AppError::InvalidChain(entry.seq);
        if entry.kind == crate::AuditEventKind::SourceManifestV2 {
            let source =
                irmind_domain::SourceManifestV2::decode(&entry.payload).map_err(|_| invalid())?;
            if source.parser_id == "parser-evtx" {
                let identity = source.identity().map_err(|_| invalid())?;
                by_manifest.insert(identity.as_str().to_owned(), source.source.sha256);
            }
        } else if entry.kind == crate::AuditEventKind::EvtxIngestSummaryV1
            && EvtxInactiveBatch::is_extension(&entry.payload)
        {
            let receipt = EvtxInactiveBatch::decode(&entry.payload, entry.seq)?;
            let digest = by_manifest.get(&receipt.manifest).ok_or_else(invalid)?;
            let bytes = hex::decode(digest.as_str()).map_err(|_| invalid())?;
            hashes.insert(bytes.try_into().map_err(|_| invalid())?);
        }
    }
    Ok(std::sync::Arc::new(hashes))
}

/// Read the ignored slot bytes from the same authorized descriptor used for
/// EVTX decoding, without interpreting them as records.
pub fn hash_inactive_slots(
    input: &mut (impl Read + Seek),
    ranges: &[(u32, u32)],
    cancel: &CancellationToken,
) -> Result<Vec<EvtxInactiveRange>, AppError> {
    if ranges.is_empty() {
        return Ok(Vec::new());
    }
    let bad = || AppError::Policy("invalid EVTX inactive slot diagnostics".into());
    let mut buffer = vec![0; usize::try_from(EVTX_SLOT_BYTES).map_err(|_| bad())?];
    let mut hashes = Vec::new();
    for &(start, end) in ranges {
        input
            .seek(SeekFrom::Start(
                EVTX_HEADER_BYTES + u64::from(start) * EVTX_SLOT_BYTES,
            ))
            .map_err(|_| bad())?;
        let mut digest = Sha256::new();
        for _ in start..end {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            input.read_exact(&mut buffer).map_err(|_| bad())?;
            if !buffer.iter().any(|byte| *byte != 0) {
                return Err(bad());
            }
            digest.update(&buffer);
        }
        hashes.push(EvtxInactiveRange {
            start,
            end,
            sha256: digest.finalize().into(),
        });
    }
    Ok(hashes)
}
