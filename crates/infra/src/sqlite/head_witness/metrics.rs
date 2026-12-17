//! Release-test measurements for the coordinator and its approval workers.
use std::{
    sync::{Mutex, MutexGuard, PoisonError},
    time::Instant,
};

#[derive(Clone, Copy, Debug)]
pub(crate) enum Phase {
    Intent,
    FileSync,
    DirectorySync,
    Promote,
    JournalCommit,
}

#[derive(Default)]
pub(crate) struct WitnessMetrics([(u64, u128); 5]);

static CURRENT: Mutex<Option<WitnessMetrics>> = Mutex::new(None);

fn current() -> MutexGuard<'static, Option<WitnessMetrics>> {
    CURRENT.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn start() {
    *current() = Some(WitnessMetrics::default());
}

pub(crate) fn finish() -> WitnessMetrics {
    current().take().unwrap_or_default()
}

impl WitnessMetrics {
    #[cfg(not(debug_assertions))]
    pub(crate) fn merge(&mut self, measured: &Self) {
        for (total, sample) in self.0.iter_mut().zip(&measured.0) {
            total.0 += sample.0;
            total.1 += sample.1;
        }
    }

    pub(crate) fn report(self, label: &str) {
        let [intent, file, directory, promote, journal] = self.0;
        println!(
            "CASE_HEAD_PHASES {label} intents={} intent_ns={} file_syncs={} file_sync_ns={} directory_syncs={} directory_ns={} promotions={} promote_ns={} wal_commits={} wal_ns={}",
            intent.0,
            intent.1,
            file.0,
            file.1,
            directory.0,
            directory.1,
            promote.0,
            promote.1,
            journal.0,
            journal.1,
        );
    }
}

pub(super) struct Guard(Phase, Option<Instant>);

pub(super) fn measure(phase: Phase) -> Guard {
    Guard(phase, current().as_ref().map(|_| Instant::now()))
}

impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(started) = self.1
            && let Some(metrics) = current().as_mut()
        {
            let step = &mut metrics.0[self.0 as usize];
            step.0 += 1;
            step.1 += started.elapsed().as_nanos();
        }
    }
}
