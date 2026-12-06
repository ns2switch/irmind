use crate::{
    AppError, AuditEventKind, CancellationToken, CaseId, Engine, PacketFileStats, RejectedSource,
};
use irmind_domain::{EvidenceHash, EvtxIngestSummaryV1, SourceManifestV2};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

const DISPLAYED_FILES: usize = 50;

impl Engine<'_> {
    /// A read-only snapshot for the analyst. Content stays inside the case UI.
    pub fn case_evidence_status(
        &self,
        id: &CaseId,
        cancel: &CancellationToken,
    ) -> Result<String, AppError> {
        let _lock = self.repo.lock_case(id)?;
        self.verify_unlocked_cancelable(id, cancel)?;
        let entries = self.audit_log.entries(id)?;
        let sources = source_manifests(&entries, None)?;
        let evtx = evtx_notices(&entries)?;
        let failures = entries
            .iter()
            .filter(|entry| entry.origin == "system")
            .map(RejectedSource::from_audit)
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
        let folder = crate::ingest_outcome::FileOutcomeReview::read(&entries)?;
        let local_blobs = self.evidence_store.evidence_hashes(id)?.len();
        let totals = self.graph.graph_summary(id).unwrap_or_else(|_| {
            "Indexed event count and time range unavailable; use /verify for details.".to_owned()
        });
        let rejected_records = sources.iter().try_fold(0u64, |total, source| {
            total
                .checked_add(source.rejected_records)
                .ok_or(AppError::InvalidChain(
                    entries.last().map_or(0, |entry| entry.seq),
                ))
        })?;
        let mut report = format!(
            "Case evidence\nSources: {} · Local evidence blobs: {local_blobs}\nRejected source attempts: {} · Rejected records in accepted sources: {rejected_records}\n{totals}\nFolder outcomes (folder imports only): {}",
            sources.len(),
            failures.len(),
            folder.summary()
        );
        let visible = &sources[..sources.len().min(DISPLAYED_FILES)];
        let packet_counters = self.capture_counters(id, visible, cancel);
        for manifest in visible {
            self.append_source_status(&mut report, manifest, &evtx)?;
            append_packet_counters(&mut report, manifest, &packet_counters);
        }
        for failed in failures.iter().take(DISPLAYED_FILES) {
            let name = self.guard.screen(failed.source())?.text;
            let name = visible_source(&name);
            let _ = write!(report, "\nFailed {name} · {}", failed.display_reason());
        }
        for notice in folder.limitations.iter().take(DISPLAYED_FILES) {
            let (path, reason) = notice.description();
            let path = visible_source(&self.guard.screen(path)?.text);
            let fingerprint = notice.fingerprint_display();
            let _ = write!(
                report,
                "\n{path} · {reason} · {fingerprint} · audit #{}",
                notice.sequence
            );
        }
        if sources.len() > DISPLAYED_FILES
            || failures.len() > DISPLAYED_FILES
            || folder.limitations.len() > DISPLAYED_FILES
        {
            let _ = write!(
                report,
                "\nShowing up to {DISPLAYED_FILES} entries per list. Totals include every authenticated entry."
            );
        }
        Ok(report)
    }

    /// Attach local per-file counters to the result of a completed ingestion.
    pub fn packet_ingest_notices_since(
        &self,
        id: &CaseId,
        since: u64,
        cancel: &CancellationToken,
    ) -> Result<Vec<String>, AppError> {
        let _lock = self.repo.lock_case(id)?;
        let entries = self.audit_log.entries(id)?;
        let captures = source_manifests(&entries, Some(since))?
            .into_iter()
            .filter(is_pcap)
            .take(DISPLAYED_FILES)
            .collect::<Vec<_>>();
        if captures.is_empty() {
            return Ok(Vec::new());
        }
        self.verify_unlocked_cancelable(id, cancel)?;
        let counters = self.capture_counters(id, &captures, cancel);
        captures
            .iter()
            .map(|manifest| {
                let name = self.guard.screen(&manifest.source.source)?.text;
                let mut line = visible_source(&name);
                append_packet_counters(&mut line, manifest, &counters);
                Ok(line)
            })
            .collect()
    }

    fn capture_counters(
        &self,
        id: &CaseId,
        sources: &[SourceManifestV2],
        cancel: &CancellationToken,
    ) -> Result<BTreeMap<String, PacketFileStats>, AppError> {
        let targets = sources
            .iter()
            .filter(|source| is_pcap(source))
            .map(|source| source.source.sha256.as_str().to_owned())
            .collect::<BTreeSet<_>>();
        if targets.is_empty() {
            return Ok(BTreeMap::new());
        }
        self.graph.packet_file_stats(id, &targets, cancel)
    }

    fn append_source_status(
        &self,
        report: &mut String,
        manifest: &SourceManifestV2,
        evtx: &[(String, EvtxIngestSummaryV1)],
    ) -> Result<(), AppError> {
        let name = visible_source(&self.guard.screen(&manifest.source.source)?.text);
        let _ = write!(
            report,
            "\n{} · {} bytes · SHA-256 {} · {}",
            name,
            manifest.source.size,
            manifest.source.sha256.as_str(),
            manifest.parser_id
        );
        if let Some((_, summary)) = evtx
            .iter()
            .find(|(path, _)| path == &manifest.source.source)
        {
            let _ = write!(
                report,
                " · EVTX {} · header CRC {} · records {} accepted / {} rejected · chunks {} valid / {} unallocated / {} rejected / {} truncated tail",
                if summary.flags & 1 != 0 {
                    "dirty"
                } else {
                    "clean"
                },
                if summary.header_crc_valid {
                    "valid"
                } else {
                    "invalid"
                },
                summary.retained_records,
                summary.rejected_records,
                summary.valid_chunks,
                summary.unallocated_chunks,
                summary.rejected_chunks,
                u8::from(summary.truncated_tail)
            );
            if summary.rejected_chunks != 0 || summary.truncated_tail {
                report.push_str(" · WARNING: recovered source may contain gaps");
            }
        }
        Ok(())
    }
}

fn source_manifests(
    entries: &[crate::SignedEntry],
    since: Option<u64>,
) -> Result<Vec<SourceManifestV2>, AppError> {
    entries
        .iter()
        .filter(|entry| {
            entry.kind == AuditEventKind::SourceManifestV2
                && since.is_none_or(|since| entry.seq > since)
        })
        .map(|entry| {
            SourceManifestV2::decode(&entry.payload).map_err(|_| AppError::InvalidChain(entry.seq))
        })
        .collect()
}

fn is_pcap(manifest: &SourceManifestV2) -> bool {
    manifest.parser_id == "parser-pcap" && manifest.parser_version == "pcap-source-v1"
}

fn append_packet_counters(
    report: &mut String,
    manifest: &SourceManifestV2,
    counters: &Result<BTreeMap<String, PacketFileStats>, AppError>,
) {
    if !is_pcap(manifest) {
        return;
    }
    let Some(sum) = counters
        .as_ref()
        .ok()
        .and_then(|files| files.get(manifest.source.sha256.as_str()))
    else {
        report.push_str(" · PCAP packet counters unavailable");
        return;
    };
    let _ = write!(
        report,
        " · PCAP {} packets · {} undecoded · {} truncated snapshots · {} fragmented · {} discarded incomplete records · DNS {} · TLS ClientHello {} · HTTP requests {}",
        sum.packets,
        sum.unclassified,
        sum.snapshot_truncated,
        sum.fragmented,
        manifest.rejected_records,
        sum.dns,
        sum.tls_client_hello,
        sum.http_requests,
    );
}

/// A bounded view of authenticated EVTX receipts, keyed by signed source name.
pub(crate) fn evtx_notices(
    entries: &[crate::SignedEntry],
) -> Result<Vec<(String, EvtxIngestSummaryV1)>, AppError> {
    let mut manifests: BTreeMap<EvidenceHash, String> = BTreeMap::new();
    for entry in entries
        .iter()
        .filter(|entry| entry.kind == AuditEventKind::SourceManifestV2)
    {
        let source = SourceManifestV2::decode(&entry.payload)
            .map_err(|_| AppError::InvalidChain(entry.seq))?;
        if source.parser_id == "parser-evtx" {
            manifests.insert(
                source
                    .identity()
                    .map_err(|_| AppError::InvalidChain(entry.seq))?,
                source.source.source,
            );
        }
    }
    entries
        .iter()
        .filter(|entry| entry.kind == AuditEventKind::EvtxIngestSummaryV1)
        .map(|entry| {
            let receipt = EvtxIngestSummaryV1::decode(&entry.payload)
                .map_err(|_| AppError::InvalidChain(entry.seq))?;
            let path = manifests
                .get(&receipt.manifest)
                .ok_or(AppError::InvalidChain(entry.seq))?;
            Ok((path.clone(), receipt))
        })
        .collect()
}

fn visible_source(value: &str) -> String {
    let mut safe = String::new();
    for ch in value.chars() {
        if ch.is_control()
            || matches!(ch, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
        {
            safe.extend(ch.escape_default());
        } else {
            safe.push(ch);
        }
    }
    safe
}
