//! Optional in-process timing counters; no evidence content is recorded.
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[derive(Default)]
pub(crate) struct ParquetProfile {
    hash: AtomicU64,
    row: AtomicU64,
    parquet: AtomicU64,
    partition_finalize: AtomicU64,
    staged_sources: AtomicU64,
    query_verify: AtomicU64,
    query_scan: AtomicU64,
    query_normalize: AtomicU64,
    query_aggregate: AtomicU64,
    staging_peak: AtomicU64,
    pub(super) staging_live: AtomicU64,
    sort: [AtomicU64; 8],
    partition_phases: [AtomicU64; 6],
    #[cfg(test)]
    cpu: BenchCpu,
    mapping_phases: [AtomicU64; 3],
    capture_input: AtomicU64,
    quota_wait: AtomicU64,
    quota_locked: AtomicU64,
    #[cfg(test)]
    capture_active: AtomicU64,
    #[cfg(test)]
    capture_peak: AtomicU64,
    concurrency_phases: [AtomicU64; 6],
}

impl ParquetProfile {
    fn nanos(duration: Duration) -> u64 {
        u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
    }

    pub(super) fn record_concurrency(&self, phase: ConcurrencyPhase, duration: Duration) {
        self.concurrency_phases[phase as usize].fetch_add(Self::nanos(duration), Ordering::Relaxed);
    }
    #[cfg(test)]
    pub(crate) fn concurrency_snapshot(&self) -> [Duration; 6] {
        std::array::from_fn(|i| {
            Duration::from_nanos(self.concurrency_phases[i].load(Ordering::Relaxed))
        })
    }

    pub(super) fn record_capture_input(&self, duration: Duration) {
        self.capture_input
            .fetch_add(Self::nanos(duration), Ordering::Relaxed);
    }

    pub(super) fn record_capture_quota(&self, wait: Duration, inside: Duration) {
        self.quota_wait
            .fetch_add(Self::nanos(wait), Ordering::Relaxed);
        self.quota_locked
            .fetch_add(Self::nanos(inside), Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(super) fn begin_capture_worker(&self) -> ActiveCapture<'_> {
        let active = self.capture_active.fetch_add(1, Ordering::Relaxed) + 1;
        self.capture_peak.fetch_max(active, Ordering::Relaxed);
        ActiveCapture(self)
    }

    #[cfg(test)]
    pub(crate) fn report_capture_concurrency(&self) {
        let seconds =
            |value: &AtomicU64| Duration::from_nanos(value.load(Ordering::Relaxed)).as_secs_f64();
        println!(
            "CLOUDTRAIL_CONCURRENCY max_decode_workers={} input_open_s={:.6} quota_wait_s={:.6} quota_locked_s={:.6} row_spools={}",
            self.capture_peak.load(Ordering::Relaxed),
            seconds(&self.capture_input),
            seconds(&self.quota_wait),
            seconds(&self.quota_locked),
            self.staged_sources()
        );
    }

    pub(super) fn record_hash(&self, duration: Duration) {
        self.hash
            .fetch_add(Self::nanos(duration), Ordering::Relaxed);
    }

    pub(super) fn record_row(&self, duration: Duration) {
        self.row.fetch_add(Self::nanos(duration), Ordering::Relaxed);
    }

    pub(super) fn record_parquet(&self, duration: Duration) {
        self.parquet
            .fetch_add(Self::nanos(duration), Ordering::Relaxed);
    }

    pub(super) fn record_staged_source(&self) {
        self.staged_sources.fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn staged_sources(&self) -> u64 {
        self.staged_sources.load(Ordering::Relaxed)
    }

    pub(super) fn record_partition_finalize(&self, duration: Duration) {
        self.partition_finalize
            .fetch_add(Self::nanos(duration), Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn partition_finalize_time(&self) -> Duration {
        Duration::from_nanos(self.partition_finalize.load(Ordering::Relaxed))
    }

    pub(super) fn record_query_verify(&self, duration: Duration) {
        self.query_verify
            .fetch_add(Self::nanos(duration), Ordering::Relaxed);
    }

    pub(super) fn record_query_scan(&self, duration: Duration) {
        self.query_scan
            .fetch_add(Self::nanos(duration), Ordering::Relaxed);
    }

    pub(super) fn record_query_normalize(&self, duration: Duration) {
        self.query_normalize
            .fetch_add(Self::nanos(duration), Ordering::Relaxed);
    }

    pub(super) fn record_query_aggregate(&self, duration: Duration) {
        self.query_aggregate
            .fetch_add(Self::nanos(duration), Ordering::Relaxed);
    }

    pub(super) fn mapping_timer(&self, phase: MappingPhase) -> MappingTimer<'_> {
        MappingTimer {
            profile: self,
            phase,
            started: Instant::now(),
            #[cfg(test)]
            cpu: self.cpu.sample_mapping(phase),
        }
    }
    #[cfg(test)]
    pub(crate) fn mapping_snapshot(&self) -> [Duration; 3] {
        std::array::from_fn(|i| {
            Duration::from_nanos(self.mapping_phases[i].load(Ordering::Relaxed))
        })
    }

    #[cfg(test)]
    pub(crate) fn query_detail_snapshot(&self) -> [Duration; 4] {
        [
            &self.query_verify,
            &self.query_scan,
            &self.query_normalize,
            &self.query_aggregate,
        ]
        .map(|counter| Duration::from_nanos(counter.load(Ordering::Relaxed)))
    }

    pub(super) fn query_timer(&self, phase: QueryPhase) -> QueryTimer<'_> {
        QueryTimer {
            profile: self,
            phase,
            started: Instant::now(),
        }
    }

    pub(super) fn record_staging_peak(&self, bytes: u64) {
        self.staging_peak.fetch_max(bytes, Ordering::Relaxed);
    }

    pub(super) fn record_sort_run(&self, bytes: u64, fan_in: u64, depth: u64) {
        let (count, written) = if fan_in == 0 { (0, 1) } else { (2, 3) };
        self.sort[count].fetch_add(1, Ordering::Relaxed);
        self.sort[written].fetch_add(bytes, Ordering::Relaxed);
        self.sort[4].fetch_max(fan_in, Ordering::Relaxed);
        self.sort[5].fetch_max(depth, Ordering::Relaxed);
    }

    pub(super) fn record_sort_copy(&self, bytes: u64) {
        self.sort[6].fetch_add(bytes, Ordering::Relaxed);
    }

    pub(super) fn record_abandoned_sort_bytes(&self, bytes: u64) {
        self.sort[7].fetch_add(bytes, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn sort_snapshot(&self) -> [u64; 8] {
        self.sort
            .each_ref()
            .map(|counter| counter.load(Ordering::Relaxed))
    }

    #[cfg(test)]
    pub(crate) fn temporary_disk_peak(&self) -> u64 {
        self.staging_peak.load(Ordering::Relaxed)
    }

    pub(super) fn measure(&self, phase: PartitionPhase) -> PhaseTimer<'_> {
        PhaseTimer {
            profile: self,
            phase,
            started: Instant::now(),
            #[cfg(test)]
            cpu: self.cpu.start(),
        }
    }

    #[cfg(test)]
    pub(crate) fn partition_snapshot(&self) -> [Duration; 5] {
        std::array::from_fn(|i| {
            Duration::from_nanos(self.partition_phases[i].load(Ordering::Relaxed))
        })
    }

    #[cfg(test)]
    pub(crate) fn snapshot(&self) -> [Duration; 5] {
        [
            Duration::from_nanos(self.hash.load(Ordering::Relaxed)),
            Duration::from_nanos(self.row.load(Ordering::Relaxed)),
            Duration::from_nanos(self.parquet.load(Ordering::Relaxed)),
            Duration::from_nanos(self.query_verify.load(Ordering::Relaxed)),
            Duration::from_nanos(self.query_scan.load(Ordering::Relaxed)),
        ]
    }
}

#[cfg(test)]
pub(super) struct ActiveCapture<'a>(&'a ParquetProfile);

#[cfg(test)]
impl Drop for ActiveCapture<'_> {
    fn drop(&mut self) {
        self.0.capture_active.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Clone, Copy)]
pub(super) enum PartitionPhase {
    Stage,
    Sort,
    Replay,
    SourceVerify,
    Publish,
    Capture,
}

pub(super) struct PhaseTimer<'a> {
    profile: &'a ParquetProfile,
    phase: PartitionPhase,
    started: Instant,
    #[cfg(test)]
    cpu: Option<u64>,
}

impl Drop for PhaseTimer<'_> {
    fn drop(&mut self) {
        #[cfg(test)]
        BenchCpu::finish(self.cpu, &self.profile.cpu.partition[self.phase as usize]);
        self.profile.partition_phases[self.phase as usize].fetch_add(
            ParquetProfile::nanos(self.started.elapsed()),
            Ordering::Relaxed,
        );
    }
}

#[derive(Clone, Copy)]
pub(super) enum QueryPhase {
    Scan,
    Normalize,
    Aggregate,
}

pub(super) struct QueryTimer<'a> {
    profile: &'a ParquetProfile,
    phase: QueryPhase,
    started: Instant,
}
impl Drop for QueryTimer<'_> {
    fn drop(&mut self) {
        let elapsed = self.started.elapsed();
        match self.phase {
            QueryPhase::Scan => self.profile.record_query_scan(elapsed),
            QueryPhase::Normalize => self.profile.record_query_normalize(elapsed),
            QueryPhase::Aggregate => self.profile.record_query_aggregate(elapsed),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum MappingPhase {
    ValidateAndMap,
    Project,
    InputCommit,
}
pub(super) struct MappingTimer<'a> {
    profile: &'a ParquetProfile,
    phase: MappingPhase,
    started: Instant,
    #[cfg(test)]
    cpu: Option<u64>,
}
impl Drop for MappingTimer<'_> {
    fn drop(&mut self) {
        #[cfg(test)]
        if BenchCpu::finish(self.cpu, &self.profile.cpu.mapping[self.phase as usize]) {
            self.profile.cpu.samples[self.phase as usize].fetch_add(1, Ordering::Relaxed);
        }
        self.profile.mapping_phases[self.phase as usize].fetch_add(
            ParquetProfile::nanos(self.started.elapsed()),
            Ordering::Relaxed,
        );
    }
}

#[derive(Clone, Copy)]
pub(super) enum ConcurrencyPhase {
    ProducerQueue,
    ConsumerQueue,
    FileWrite,
    Encode,
    Sync,
    ArtifactHash,
}

#[cfg(test)]
#[derive(Default)]
struct BenchCpu {
    enabled: std::sync::atomic::AtomicBool,
    partition: [AtomicU64; 6],
    mapping: [AtomicU64; 3],
    seen: [AtomicU64; 3],
    samples: [AtomicU64; 3],
}

#[cfg(test)]
impl BenchCpu {
    fn start(&self) -> Option<u64> {
        self.enabled
            .load(Ordering::Relaxed)
            .then(ParquetProfile::thread_cpu_nanos)
            .flatten()
    }

    fn sample_mapping(&self, phase: MappingPhase) -> Option<u64> {
        if !self.enabled.load(Ordering::Relaxed) {
            return None;
        }
        let count = self.seen[phase as usize].fetch_add(1, Ordering::Relaxed);
        (count.is_multiple_of(256) || matches!(phase, MappingPhase::InputCommit))
            .then(ParquetProfile::thread_cpu_nanos)
            .flatten()
    }

    fn finish(started: Option<u64>, target: &AtomicU64) -> bool {
        let Some(start) = started else {
            return false;
        };
        let Some(end) = ParquetProfile::thread_cpu_nanos() else {
            return false;
        };
        target.fetch_add(end.saturating_sub(start), Ordering::Relaxed);
        true
    }
}

#[cfg(test)]
impl ParquetProfile {
    pub(crate) fn thread_cpu_nanos() -> Option<u64> {
        std::fs::read_to_string("/proc/thread-self/schedstat")
            .ok()?
            .split_ascii_whitespace()
            .next()?
            .parse()
            .ok()
    }

    pub(crate) fn enable_cpu_profile(&self) -> bool {
        let available = Self::thread_cpu_nanos().is_some();
        self.cpu.enabled.store(available, Ordering::Relaxed);
        available
    }

    pub(crate) fn report_cpu_profile(&self) {
        if !self.cpu.enabled.load(Ordering::Relaxed) {
            return;
        }
        let ns = |count: &AtomicU64| count.load(Ordering::Relaxed);
        let seconds = |value: u64| Duration::from_nanos(value).as_secs_f64();
        let [stage, sort, replay, verify, publish, capture] =
            self.cpu.partition.each_ref().map(ns).map(seconds);
        let estimated: [f64; 3] = std::array::from_fn(|i| {
            let samples = ns(&self.cpu.samples[i]);
            if samples == 0 {
                return 0.0;
            }
            let estimate = u128::from(ns(&self.cpu.mapping[i])) * u128::from(ns(&self.cpu.seen[i]))
                / u128::from(samples);
            seconds(u64::try_from(estimate).unwrap_or(u64::MAX))
        });
        println!(
            "CLOUDTRAIL_CPU phase_capture={capture:.6} phase_stage={stage:.6} phase_sort={sort:.6} phase_replay={replay:.6} phase_source_verify={verify:.6} phase_publish={publish:.6} sampled_validate_map={:.6} sampled_projection={:.6} input_commit={:.6} mapping_samples={:?}",
            estimated[0],
            estimated[1],
            estimated[2],
            self.cpu.samples.each_ref().map(ns)
        );
    }
}
