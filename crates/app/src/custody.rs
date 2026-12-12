use crate::{AppError, CancellationToken, CaseId, CaseSeal, Engine, SignedEntry};
use std::path::Path;

/// Verify disjoint ranges of the same immutable prefix. Each entry checks
/// its recorded predecessor against the adjacent entry, including joins.
#[doc(hidden)]
pub fn check_case_prefix_entries(
    entries: &[SignedEntry],
    workers: usize,
    cancel: &CancellationToken,
    check: impl Sync + Fn(usize, [u8; 32], &SignedEntry) -> Result<(), AppError>,
) -> Result<(), AppError> {
    check_case_window(entries, [0; 32], workers, 4_096, cancel, check)
}

fn check_case_window(
    entries: &[SignedEntry],
    preceding_hash: [u8; 32],
    workers: usize,
    parallel_threshold: usize,
    cancel: &CancellationToken,
    check: impl Sync + Fn(usize, [u8; 32], &SignedEntry) -> Result<(), AppError>,
) -> Result<(), AppError> {
    let check_range = |offset: usize, range: &[SignedEntry]| {
        let mut previous = if offset == 0 {
            preceding_hash
        } else {
            entries[offset - 1].hash
        };
        for (index, entry) in range.iter().enumerate() {
            if index.is_multiple_of(256) && cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            check(offset + index, previous, entry)?;
            previous = entry.hash;
        }
        Ok(())
    };
    if workers < 2 || entries.len() < parallel_threshold {
        return check_range(0, entries);
    }
    let size = entries.len().div_ceil(workers.min(7));
    std::thread::scope(|scope| {
        let check_range = &check_range;
        let jobs = entries
            .chunks(size)
            .enumerate()
            .map(|(index, chunk)| scope.spawn(move || check_range(index * size, chunk)))
            .collect::<Vec<_>>();
        let mut result = Ok(());
        for job in jobs {
            let checked = job.join().unwrap_or(Err(AppError::InvalidChain(0)));
            if result.is_ok() {
                result = checked;
            }
        }
        result
    })
}

pub fn verify_export(
    verifier: &dyn crate::ExportVerifier,
    path: &Path,
    expected_key: Option<&str>,
) -> Result<(String, usize), AppError> {
    verifier.verify_export(path, expected_key)
}

pub fn verify_export_details(
    verifier: &dyn crate::ExportVerifier,
    path: &Path,
    expected_key: Option<&str>,
) -> Result<crate::ExportVerification, AppError> {
    verifier.verify_export_details(path, expected_key)
}

pub fn export_case(
    engine: &Engine<'_>,
    exporter: &dyn crate::CaseExporter,
    id: &CaseId,
    path: &Path,
    cancel: &CancellationToken,
) -> Result<String, AppError> {
    if cancel.is_cancelled() {
        return Err(AppError::Cancelled);
    }
    let _case_lock = engine.repo.lock_case(id)?;
    engine.verify_unlocked_cancelable(id, cancel)?;
    if !engine.repo.get_case(id)?.sealed {
        return Err(AppError::Fixed(
            crate::FixedAppError::PolicySealTheCaseBeforeExport,
        ));
    }
    if cancel.is_cancelled() {
        return Err(AppError::Cancelled);
    }
    exporter.export_case(id, path, cancel)
}

pub fn export_case_with_originals(
    engine: &Engine<'_>,
    exporter: &dyn crate::LargeCaseExporter,
    id: &CaseId,
    path: &Path,
    source_root: Option<&Path>,
    include_originals: bool,
    cancel: &CancellationToken,
) -> Result<String, AppError> {
    if cancel.is_cancelled() {
        return Err(AppError::Cancelled);
    }
    let _case_lock = engine.repo.lock_case(id)?;
    engine.verify_unlocked_cancelable(id, cancel)?;
    if !engine.repo.get_case(id)?.sealed {
        return Err(AppError::Fixed(
            crate::FixedAppError::PolicySealTheCaseBeforeExport,
        ));
    }
    exporter.export_case(id, path, source_root, include_originals, cancel)
}

pub struct SealPreview {
    entry: SignedEntry,
    seal: CaseSeal,
}

impl SealPreview {
    pub fn case_id(&self) -> &str {
        &self.entry.case_id
    }
    pub fn entry_count(&self) -> u64 {
        self.entry.seq
    }
    pub fn final_hash(&self) -> [u8; 32] {
        self.entry.hash
    }
    pub fn analyst_key_fingerprint(&self) -> &str {
        &self.seal.analyst_key_fingerprint
    }
}

pub(crate) mod incremental;
mod migration;
mod replay_witness;
pub use replay_witness::AuditReplayWitness;
mod seal_verify;
mod streamed_evidence;
mod workspace_open;

fn owned_audit_bytes(entry: &crate::SignedEntry) -> usize {
    entry.payload.len()
        + entry.origin.len()
        + entry.case_id.len()
        + entry.public_key.len()
        + entry.sig.len()
        + entry.evidence.as_ref().map_or(0, String::len)
        + std::mem::size_of::<crate::SignedEntry>()
}

pub(crate) use seal_verify::VerifiedCase;
pub use seal_verify::VerifiedCaseNotices;
pub use workspace_open::IngestionBatches;
pub(crate) use workspace_open::VerifiedWorkspace;

/// Diagnostic projection tied to an authenticated audit head.
#[doc(hidden)]
pub struct StreamedCaseViews {
    pub head: [u8; 32],
    pub count: usize,
    pub approvals: Vec<crate::ApprovalRequest>,
    pub findings: Vec<crate::Finding>,
    pub budget: crate::CaseBudgetStatus,
    pub folder_outcomes: crate::ingest_outcome::FileOutcomeReview,
}
