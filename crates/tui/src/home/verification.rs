//! Background verification of cases listed on the home screen.
use super::{CancellationToken, CaseId, CaseRow, CaseStatus, Engine, Result, mpsc};

pub(super) struct CaseScanner<'scope> {
    cancel: CancellationToken,
    worker: std::thread::ScopedJoinHandle<'scope, Result<()>>,
    statuses: mpsc::Receiver<(CaseId, CaseStatus)>,
}

impl<'scope> CaseScanner<'scope> {
    pub(super) fn start<'env>(
        scope: &'scope std::thread::Scope<'scope, 'env>,
        engine: &'env Engine<'_>,
        shutdown: &CancellationToken,
        rows: &[CaseRow],
    ) -> Self {
        let (send, statuses) = mpsc::channel();
        let cancel = shutdown.child_token();
        let worker_cancel = cancel.clone();
        let rows: Vec<_> = rows
            .iter()
            .map(|row| (row.id.clone(), row.status))
            .collect();
        let worker = scope.spawn(move || {
            for (id, status) in rows {
                if worker_cancel.is_cancelled() {
                    break;
                }
                let next = match engine.verify_cancelable(&id, &worker_cancel) {
                    Ok(_) => status,
                    Err(irmind_app::AppError::Cancelled) => {
                        engine.record_cancellation(&id, irmind_app::CancelledOperation::Verify)?;
                        break;
                    }
                    Err(_) => CaseStatus::Inconsistent,
                };
                if send.send((id, next)).is_err() {
                    break;
                }
            }
            Ok(())
        });
        Self {
            cancel,
            worker,
            statuses,
        }
    }

    pub(super) fn next(&self) -> Option<(CaseId, CaseStatus)> {
        self.statuses.try_recv().ok()
    }

    pub(super) fn stop(self) -> Result<()> {
        self.cancel.cancel();
        self.worker
            .join()
            .map_err(|_| anyhow::anyhow!("case verification worker failed"))?
    }
}
