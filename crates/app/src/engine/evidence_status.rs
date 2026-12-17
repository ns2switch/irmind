use crate::{AppError, AuditEventKind, CancellationToken, CaseId, Engine, RejectedSource};
use irmind_domain::{EvidenceHash, EvtxIngestSummaryV1, SourceManifestV2};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::{Duration, Instant};

type EvtxNotice = (String, EvtxIngestSummaryV1, u32);

const DISPLAYED_FILES: usize = 50;
const EVIDENCE_STATUS_BUDGET: Duration = Duration::from_secs(25);

#[derive(Default)]
struct EvidenceStatus {
    sources: Vec<SourceManifestV2>,
    failures: Vec<RejectedSource>,
    source_count: usize,
    failure_count: usize,
    records: u64,
    rejected_records: u64,
}

impl EvidenceStatus {
    fn accept(&mut self, entry: &crate::SignedEntry) -> Result<(), AppError> {
        let invalid = || AppError::InvalidChain(entry.seq);
        match entry.kind {
            AuditEventKind::SourceManifestV2 => {
                let manifest = SourceManifestV2::decode(&entry.payload).map_err(|_| invalid())?;
                self.source_count += 1;
                self.rejected_records = self
                    .rejected_records
                    .checked_add(manifest.rejected_records)
                    .ok_or_else(invalid)?;
                if self.sources.len() < DISPLAYED_FILES {
                    self.sources.push(manifest);
                }
            }
            AuditEventKind::SourceRecordSetV1 => {
                let records = irmind_domain::SourceRecordSetV1::decode(&entry.payload)
                    .map_err(|_| invalid())?
                    .records();
                self.records = self.records.checked_add(records).ok_or_else(invalid)?;
            }
            _ => {}
        }
        if entry.origin == "system"
            && let Some(failure) = RejectedSource::from_audit(entry)?
        {
            self.failure_count += 1;
            if self.failures.len() < DISPLAYED_FILES {
                self.failures.push(failure);
            }
        }
        Ok(())
    }
}

impl Engine<'_> {
    /// A read-only snapshot for the analyst. Content stays inside the case UI.
    pub fn case_evidence_status(
        &self,
        id: &CaseId,
        cancel: &CancellationToken,
    ) -> Result<String, AppError> {
        within_evidence_budget(cancel, EVIDENCE_STATUS_BUDGET, |cancel| {
            self.read_evidence_status(id, cancel)
        })
    }

    fn read_evidence_status(
        &self,
        id: &CaseId,
        cancel: &CancellationToken,
    ) -> Result<String, AppError> {
        let _lock = self.repo.lock_case(id)?;
        let mut summary = EvidenceStatus::default();
        let case = self.repo.get_case(id)?;
        if let Some(verified) =
            self.verify_workspace_while(case, false, false, cancel, |entry| summary.accept(entry))?
        {
            return self.render_evidence_status(
                summary,
                verified.snapshot.hashes.len(),
                &verified.folder_outcomes,
                &[],
                cancel,
            );
        }
        let snapshot = self.verified_case_unlocked(id, cancel)?;
        let mut summary = EvidenceStatus::default();
        for entry in &snapshot.entries {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            summary.accept(entry)?;
        }
        let evtx = evtx_notices(&snapshot.entries)?;
        let folder = crate::ingest_outcome::FileOutcomeReview::read(&snapshot.entries)?;
        self.render_evidence_status(
            summary,
            snapshot.evidence_hashes.len(),
            &folder,
            &evtx,
            cancel,
        )
    }

    fn render_evidence_status(
        &self,
        summary: EvidenceStatus,
        local_blobs: usize,
        folder: &crate::ingest_outcome::FileOutcomeReview,
        evtx: &[EvtxNotice],
        cancel: &CancellationToken,
    ) -> Result<String, AppError> {
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        let EvidenceStatus {
            sources,
            failures,
            source_count,
            failure_count,
            records,
            rejected_records,
        } = summary;
        let mut report = format!(
            "Case evidence\nSources: {} · Local evidence blobs: {local_blobs}\nRejected source attempts: {} · Rejected records in accepted sources: {rejected_records}\nRecords committed by source decoders: {records} · Use /graph for indexed event coverage and time range.\nFolder outcomes (folder imports only): {}",
            source_count,
            failure_count,
            folder.summary()
        );
        let partial_evtx = evtx.iter().filter(|(_, _, skipped)| *skipped != 0).count();
        if partial_evtx != 0 {
            let _ = write!(
                report,
                "\nPartial EVTX sources with nonzero slots outside the active range: {partial_evtx}"
            );
        }
        let hints = folder.omitted_format_hints();
        if !hints.is_empty() {
            report.push_str("\nOmitted evidence · format hints from signed filenames:");
            for (hint, count) in hints {
                let (format, guidance) = hint.guidance();
                let _ = write!(report, "\n  {format}: {count} · {guidance}");
            }
        }
        for manifest in sources.iter().take(DISPLAYED_FILES) {
            self.append_source_status(&mut report, manifest, evtx)?;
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
        if source_count > DISPLAYED_FILES
            || failure_count > DISPLAYED_FILES
            || folder.limitations.len() > DISPLAYED_FILES
        {
            let _ = write!(
                report,
                "\nShowing up to {DISPLAYED_FILES} entries per list. Totals include every authenticated entry."
            );
        }
        Ok(report)
    }

    fn append_source_status(
        &self,
        report: &mut String,
        manifest: &SourceManifestV2,
        evtx: &[EvtxNotice],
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
        if let Some((_, summary, inactive)) = evtx
            .iter()
            .find(|(path, _, _)| path == &manifest.source.source)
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
            if *inactive != 0 {
                let _ = write!(
                    report,
                    " · PARTIAL: {inactive} nonzero slots outside the active range were not decoded"
                );
            }
            if summary.rejected_chunks != 0 || summary.truncated_tail {
                report.push_str(" · WARNING: recovered source may contain gaps");
            }
        }
        Ok(())
    }
}

fn within_evidence_budget<T>(
    cancel: &CancellationToken,
    budget: Duration,
    read: impl FnOnce(&CancellationToken) -> Result<T, AppError>,
) -> Result<T, AppError> {
    let started = Instant::now();
    let worker_cancel = cancel.child_token();
    let result = std::thread::scope(|scope| {
        let (done, completion) = std::sync::mpsc::channel::<()>();
        let deadline_cancel = worker_cancel.clone();
        scope.spawn(move || {
            if completion.recv_timeout(budget.saturating_sub(started.elapsed()))
                == Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            {
                deadline_cancel.cancel();
            }
        });
        let result = read(&worker_cancel);
        let elapsed = started.elapsed();
        drop(done);
        (result, elapsed)
    });
    match result {
        (Ok(_) | Err(AppError::Cancelled), _) if cancel.is_cancelled() => Err(AppError::Cancelled),
        (Ok(_) | Err(AppError::Cancelled), elapsed) if elapsed >= budget => Err(AppError::Fixed(
            crate::FixedAppError::EvidenceStatusDeadline {
                seconds: budget.as_secs(),
            },
        )),
        (result, _) => result,
    }
}

/// A bounded view of authenticated EVTX receipts, keyed by signed source name.
pub(crate) fn evtx_notices(entries: &[crate::SignedEntry]) -> Result<Vec<EvtxNotice>, AppError> {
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
    let mut summaries = Vec::new();
    let mut inactive = BTreeMap::<String, u32>::new();
    for entry in entries
        .iter()
        .filter(|entry| entry.kind == AuditEventKind::EvtxIngestSummaryV1)
    {
        if crate::evtx_inactive::EvtxInactiveBatch::is_extension(&entry.payload) {
            let batch = crate::evtx_inactive::EvtxInactiveBatch::decode(&entry.payload, entry.seq)?;
            *inactive.entry(batch.manifest).or_default() += batch
                .ranges
                .iter()
                .map(|range| range.end - range.start)
                .sum::<u32>();
        } else {
            let receipt = EvtxIngestSummaryV1::decode(&entry.payload)
                .map_err(|_| AppError::InvalidChain(entry.seq))?;
            let path = manifests
                .get(&receipt.manifest)
                .ok_or(AppError::InvalidChain(entry.seq))?;
            summaries.push((path.clone(), receipt, 0));
        }
    }
    for (_, receipt, skipped) in &mut summaries {
        *skipped = inactive
            .remove(receipt.manifest.as_str())
            .unwrap_or_default();
    }
    Ok(summaries)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_timeout_is_distinct_from_cancellation_and_custody_failure() {
        let cancel = CancellationToken::new();
        let timeout = within_evidence_budget(&cancel, Duration::ZERO, |child| {
            let started = Instant::now();
            while !child.is_cancelled() && started.elapsed() < Duration::from_secs(2) {
                std::thread::yield_now();
            }
            assert!(child.is_cancelled());
            Err::<(), _>(AppError::Cancelled)
        });
        assert!(matches!(
            timeout,
            Err(AppError::Fixed(
                crate::FixedAppError::EvidenceStatusDeadline { seconds: 0 }
            ))
        ));
        assert!(!cancel.is_cancelled());

        let invalid = within_evidence_budget(&cancel, Duration::ZERO, |_| {
            Err::<(), _>(AppError::InvalidChain(1))
        });
        assert!(matches!(invalid, Err(AppError::InvalidChain(1))));

        cancel.cancel();
        let cancelled = within_evidence_budget(&cancel, Duration::ZERO, |_| Ok(()));
        assert!(matches!(cancelled, Err(AppError::Cancelled)));
    }
}
