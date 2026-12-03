use irmind_app::{AppError, CancellationToken, CaseId, Engine};
use std::thread::{Scope, ScopedJoinHandle};
use std::time::{Duration, Instant};

type RunningHook<'scope> = (
    CancellationToken,
    ScopedJoinHandle<'scope, Result<Option<String>, AppError>>,
);

pub(in crate::case) struct HookFooter<'scope> {
    next: Instant,
    running: Option<RunningHook<'scope>>,
    pub(in crate::case) text: Option<String>,
}

impl Default for HookFooter<'_> {
    fn default() -> Self {
        Self {
            next: Instant::now(),
            running: None,
            text: None,
        }
    }
}

impl<'scope> HookFooter<'scope> {
    pub(super) fn tick<'env>(
        &mut self,
        scope: &'scope Scope<'scope, 'env>,
        engine: &'env Engine<'_>,
        id: &'env CaseId,
        shutdown: &CancellationToken,
        idle: bool,
    ) {
        if self
            .running
            .as_ref()
            .is_some_and(|(_, job)| job.is_finished())
            && let Some((_, job)) = self.running.take()
        {
            self.text = match job.join() {
                Ok(Ok(value)) => value,
                Ok(Err(AppError::Cancelled)) => None,
                _ => Some("Local hook status unavailable".into()),
            };
            self.next = Instant::now() + Duration::from_secs(2);
        }

        if idle && self.running.is_none() && Instant::now() >= self.next {
            let cancel = shutdown.child_token();
            let worker = cancel.clone();
            let job = scope.spawn(move || engine.refresh_hook_status(id, &worker));
            self.running = Some((cancel, job));
        }
    }

    pub(super) fn stop(&self) {
        if let Some((cancel, _)) = &self.running {
            cancel.cancel();
        }
    }
}

impl Drop for HookFooter<'_> {
    fn drop(&mut self) {
        self.stop();
    }
}
