//! Per-thread release-test measurements. The shipping write path has no timers.
use std::{cell::RefCell, time::Instant};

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

thread_local! {
    static CURRENT: RefCell<Option<WitnessMetrics>> = const { RefCell::new(None) };
}

pub(crate) fn start() {
    CURRENT.with_borrow_mut(|current| *current = Some(WitnessMetrics::default()));
}

pub(crate) fn finish() -> WitnessMetrics {
    CURRENT.with_borrow_mut(Option::take).unwrap_or_default()
}

impl WitnessMetrics {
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
    Guard(
        phase,
        CURRENT.with_borrow(|current| current.as_ref().map(|_| Instant::now())),
    )
}

impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(started) = self.1 {
            CURRENT.with_borrow_mut(|current| {
                if let Some(metrics) = current {
                    let step = &mut metrics.0[self.0 as usize];
                    step.0 += 1;
                    step.1 += started.elapsed().as_nanos();
                }
            });
        }
    }
}
