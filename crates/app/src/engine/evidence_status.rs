use crate::{AppError, AuditEventKind, CancellationToken, CaseId, Engine, RejectedSource};
use irmind_domain::{EvidenceHash, EvtxIngestSummaryV1, SourceManifestV2};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::{Duration, Instant};

const DISPLAYED_FILES: usize = 50;
const EVIDENCE_STATUS_BUDGET: Duration = Duration::from_secs(25);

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

    #[allow(
        clippy::too_many_lines,
        reason = "Render all counts and dispositions from one verified case snapshot."
    )]
    fn read_evidence_status(
        &self,
        id: &CaseId,
        cancel: &CancellationToken,
    ) -> Result<String, AppError> {
        let _lock = self.repo.lock_case(id)?;
        let snapshot = self.verified_case_unlocked(id, cancel)?;
        let entries = &snapshot.entries;
        let sources = entries
            .iter()
            .filter(|entry| entry.kind == AuditEventKind::SourceManifestV2)
            .map(|entry| {
                SourceManifestV2::decode(&entry.payload)
                    .map_err(|_| AppError::InvalidChain(entry.seq))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let evtx = evtx_notices(entries)?;
        let failures = entries
            .iter()
            .filter(|entry| entry.origin == "system")
            .map(RejectedSource::from_audit)
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
        let folder = crate::ingest_outcome::FileOutcomeReview::read(entries)?;
        let local_blobs = snapshot.evidence_hashes.len();
        let records = entries
            .iter()
            .filter(|entry| entry.kind == AuditEventKind::SourceRecordSetV1)
            .try_fold(0u64, |total, entry| {
                let set = irmind_domain::SourceRecordSetV1::decode(&entry.payload)
                    .map_err(|_| AppError::InvalidChain(entry.seq))?;
                total
                    .checked_add(set.records())
                    .ok_or(AppError::InvalidChain(entry.seq))
            })?;
        let rejected_records = sources.iter().try_fold(0u64, |total, source| {
            total
                .checked_add(source.rejected_records)
                .ok_or(AppError::InvalidChain(
                    entries.last().map_or(0, |entry| entry.seq),
                ))
        })?;
        let mut report = format!(
            "Case evidence\nSources: {} · Local evidence blobs: {local_blobs}\nRejected source attempts: {} · Rejected records in accepted sources: {rejected_records}\nRecords committed by source decoders: {records} · Use /graph for indexed event coverage and time range.\nFolder outcomes (folder imports only): {}",
            sources.len(),
            failures.len(),
            folder.summary()
        );
        let hints = folder.omitted_format_hints();
        if !hints.is_empty() {
            report.push_str("\nOmitted evidence · format hints from signed filenames:");
            for (hint, count) in hints {
                let (format, guidance) = hint.guidance();
                let _ = write!(report, "\n  {format}: {count} · {guidance}");
            }
        }
        for manifest in sources.iter().take(DISPLAYED_FILES) {
            self.append_source_status(&mut report, manifest, &evtx)?;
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
