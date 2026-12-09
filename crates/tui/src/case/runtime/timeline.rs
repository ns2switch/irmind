use super::CaseState;
use irmind_app::GraphQueryFilter;
use irmind_app::{AppError, AuditEventKind, CancellationToken, CaseId, Engine, TimelineEvent};
use std::thread::{Scope, ScopedJoinHandle};

type TimelineJob<'scope> = (
    u64,
    CancellationToken,
    ScopedJoinHandle<'scope, Result<Vec<TimelineEvent>, AppError>>,
);

#[derive(Default)]
pub(in crate::case) struct TimelineRefresh<'scope> {
    current: Option<u64>,
    running: Option<TimelineJob<'scope>>,
}

impl<'scope> TimelineRefresh<'scope> {
    pub(super) fn tick<'env>(
        &mut self,
        scope: &'scope Scope<'scope, 'env>,
        engine: &'env Engine<'_>,
        id: &'env CaseId,
        shutdown: &CancellationToken,
        state: &mut CaseState,
        idle: bool,
    ) {
        let visible = state.sidebar_visible && state.tab == 0;
        if !visible && self.running.is_none() {
            return;
        }
        let generation = state.entries.iter().rev().find_map(|entry| {
            (entry.kind == AuditEventKind::ParquetArtifactV3).then_some(entry.seq)
        });
        if let Some((started, cancel, job)) = &self.running {
            if Some(*started) != generation || !idle || !visible {
                cancel.cancel();
            }
            if !job.is_finished() {
                return;
            }
        }
        if let Some((started, cancel, job)) = self.running.take() {
            let result = job.join();
            if !cancel.is_cancelled() && Some(started) == generation && idle && visible {
                self.current = generation;
                state.timeline = match result {
                    Ok(Ok(events)) => Ok(events),
                    Ok(Err(AppError::Fixed(irmind_app::FixedAppError::AdapterPolicy(
                        irmind_app::AdapterPolicyError::GraphQueryDeadline,
                    )))) => {
                        let sources = state
                            .entries
                            .iter()
                            .filter(|entry| entry.kind == AuditEventKind::SourceManifestV2)
                            .count();
                        Err(format!(
                            "Timeline preview exceeded its time budget ({sources} sources). Use /timeline for an explicit query. The case is open."
                        ))
                    }
                    _ => Err("Timeline preview is unavailable. Use /timeline or check custody with /verify.".into()),
                };
            } else {
                state.timeline = Ok(Vec::new());
            }
        }
        if let Some(generation) = generation
            && self.current != Some(generation)
            && visible
            && idle
        {
            state.timeline = Err("Calculating timeline…".into());
            let cancel = shutdown.child_token();
            let worker = cancel.clone();
            let job = scope.spawn(move || {
                engine.graph.timeline_filtered_cancelable(
                    id,
                    &GraphQueryFilter::default(),
                    30,
                    &worker,
                )
            });
            self.running = Some((generation, cancel, job));
        }
    }

    pub(super) fn stop(&self) {
        if let Some((_, cancel, _)) = &self.running {
            cancel.cancel();
        }
    }
}

impl Drop for TimelineRefresh<'_> {
    fn drop(&mut self) {
        self.stop();
    }
}
