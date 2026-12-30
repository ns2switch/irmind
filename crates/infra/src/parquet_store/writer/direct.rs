//! One final-file writer per compatible partition/schema with deterministic eviction.
use super::{
    AppError, ArtifactKind, ArtifactSink, BTreeMap, CancellationToken, EvidenceHash, Partition,
    Path, RecordBatch, RecordRow, StagedArtifact, invalid_source, precise, table_batches,
};
use crate::parquet_store::partitioning::Allocator;
use crate::parquet_store::query::network::totals::{GroupBudget, PacketTotals};
use crate::parquet_store::scan::event_query::cloudtrail_hourly::{
    capture::{Capture, Scratch},
    filter::Filter,
};
mod finalize;
mod rows;
use rows::{bounded_rows, stable_rows};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Instant;

const OPEN_FILES: usize = 192;
// Eight speculative lanes leave headroom for capture and sort descriptors on
// installations with a 1,024-descriptor budget. An over-wide group goes through
// the ordinary writer so extra lanes never alter its physical file boundaries.
const WINDOW_OPEN_FILES: usize = 80;
const WRITER_MEMORY: usize = 128 * 1024 * 1024;
const FINAL_FILE_BYTES: usize = 64 * 1024 * 1024;
const FINAL_ROW_GROUPS: usize = 64;
const FILE_SOURCES: usize = 128;
const BUFFER_BYTES: usize = 1024 * 1024;
const ROW_GROUP: usize = 8192;
const MAX_UNRESERVED_ARTIFACTS: usize = 8192;
// The previous count allowed up to 8,192 V3 descriptors at a 16 KiB
// binary-envelope limit. Charge their hexadecimal representation instead.
const CAPTURED_METADATA_BYTES: usize = MAX_UNRESERVED_ARTIFACTS * 32 * 1024;
type Key = (Partition, ArtifactKind);
struct ScopeCache {
    date: String,
    profile: irmind_app::PartitionProfile,
    values: [String; 4],
    scope: irmind_domain::ArtifactPartitionV2,
}

#[derive(Default)]
pub(in crate::parquet_store) struct AllocationProof {
    transitions: Vec<ScopeCache>,
    retained_bytes: usize,
}

impl AllocationProof {
    fn record(&mut self, step: &ScopeCache) -> bool {
        let bytes = step.date.len() + step.values.iter().map(String::len).sum::<usize>();
        self.retained_bytes = self.retained_bytes.saturating_add(bytes);
        if self.transitions.len() == 8192 || self.retained_bytes > 1024 * 1024 {
            return false;
        }
        self.transitions.push(ScopeCache {
            date: step.date.clone(),
            profile: step.profile,
            values: step.values.clone(),
            scope: step.scope.clone(),
        });
        true
    }

    pub(in crate::parquet_store) fn matches(
        &self,
        inventory: &Allocator,
    ) -> Result<bool, AppError> {
        let mut allocator = inventory.clone();
        for step in &self.transitions {
            let [account, region, host, cluster] = step.values.each_ref().map(String::as_str);
            if allocator.assign_with_cluster(
                &step.date,
                step.profile,
                [account, region, host],
                cluster,
            )? != step.scope
            {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

struct Live {
    sink: ArtifactSink,
    sources: BTreeSet<EvidenceHash>,
    touched: u64,
    capture_slot: Option<u32>,
    captured_rows: u64,
}
pub(in crate::parquet_store) struct DirectWriting<'guard> {
    grouped: BTreeMap<Partition, Vec<RecordRow>>,
    aggregate_guard: Option<&'guard dyn irmind_app::ContentGuard>,
    aggregate_capture: Option<Capture>,
    aggregate_filter: Option<Arc<Filter>>,
    capture_failed: bool,
    capture_slots: u32,
    captured_files: BTreeMap<u32, (String, u64)>,
    packet_guard: Option<&'guard dyn irmind_app::ContentGuard>,
    packet_budget: Option<GroupBudget>,
    buffered: usize,
    inflight: usize,
    profile: Option<Arc<crate::parquet_store::ParquetProfile>>,
    open: BTreeMap<Key, Live>,
    segments: BTreeMap<Key, u32>,
    clock: u64,
    last_scope: Option<ScopeCache>,

    allocation_proof: Option<AllocationProof>,
    in_window: bool,
    staged: Vec<StagedArtifact>,
    staged_metadata_bytes: usize,
    hash: EvidenceHash,
    parser: (String, String),
    routes: BTreeMap<String, Option<irmind_domain::MappingIdentityV1>>,
    sources: BTreeMap<String, String>,
    quota: Option<Arc<crate::parquet_store::mapped::CaptureQuota>>,
}
impl<'guard> DirectWriting<'guard> {
    pub(in crate::parquet_store) fn new(
        hash: EvidenceHash,
        parser: irmind_app::ParserIdentity<'_>,
        routes: BTreeMap<String, Option<irmind_domain::MappingIdentityV1>>,
        profile: Option<Arc<crate::parquet_store::ParquetProfile>>,
    ) -> Self {
        Self {
            grouped: BTreeMap::new(),
            aggregate_guard: None,
            aggregate_capture: None,
            aggregate_filter: None,
            capture_failed: false,
            capture_slots: 0,
            captured_files: BTreeMap::new(),
            packet_budget: None,
            packet_guard: None,
            buffered: 0,
            inflight: 0,
            profile,
            open: BTreeMap::new(),
            segments: BTreeMap::new(),
            clock: 0,
            last_scope: None,

            allocation_proof: None,
            in_window: false,
            staged: Vec::new(),
            staged_metadata_bytes: 0,
            hash,
            parser: (parser.name.into(), parser.version.into()),
            routes,
            sources: BTreeMap::new(),
            quota: None,
        }
    }
    pub(in crate::parquet_store) fn with_cloudtrail_guard(
        mut self,
        guard: Option<&'guard dyn irmind_app::ContentGuard>,
        filter: Option<Arc<Filter>>,
    ) -> Self {
        self.aggregate_guard = guard;
        self.aggregate_filter = filter;
        self
    }

    pub(in crate::parquet_store) fn with_capture_quota(
        mut self,
        quota: Option<Arc<crate::parquet_store::mapped::CaptureQuota>>,
    ) -> Self {
        self.quota = quota;
        self
    }

    pub(in crate::parquet_store) fn with_packet_totals(
        mut self,
        guard: Option<&'guard dyn irmind_app::ContentGuard>,
    ) -> Self {
        self.packet_guard = guard.filter(|_| self.parser.0 == "parser-pcap");
        self.packet_budget = self.packet_guard.map(|_| GroupBudget::default());
        self
    }

    pub(in crate::parquet_store) fn record_allocations(&mut self) {
        self.allocation_proof = Some(AllocationProof::default());
        self.in_window = true;
    }

    pub(in crate::parquet_store) fn take_allocation_proof(&mut self) -> Option<AllocationProof> {
        self.allocation_proof.take()
    }

    pub(in crate::parquet_store) fn register_source(
        &mut self,
        hash: &EvidenceHash,
        name: &str,
    ) -> Result<(), AppError> {
        if self.sources.len() == FILE_SOURCES && !self.sources.contains_key(hash.as_str()) {
            return Err(invalid_source());
        }
        match self.sources.get(hash.as_str()) {
            Some(existing) if existing != name => Err(AppError::Fixed(
                irmind_app::FixedAppError::PolicyMappedSourceAlreadyIndexed,
            )),
            Some(_) => Ok(()),
            None => {
                self.sources.insert(hash.as_str().into(), name.into());
                Ok(())
            }
        }
    }
    pub(in crate::parquet_store) fn push(
        &mut self,
        mut row: RecordRow,
        allocator: &mut Allocator,
        dir: &Path,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        let profile = match row.profile {
            0 => irmind_app::PartitionProfile::Unpartitioned,
            1 => irmind_app::PartitionProfile::CloudAccountRegion,
            2 => irmind_app::PartitionProfile::EndpointHost,
            3 => irmind_app::PartitionProfile::KubernetesCluster,
            _ => return Err(invalid_source()),
        };
        let date = row.partition.utc_date();
        let values = [
            row.scope_account.as_str(),
            row.scope_region.as_str(),
            row.scope_host.as_str(),
            row.scope_cluster.as_str(),
        ];
        // Repeating the immediately previous tuple cannot add a new key or
        // consume a slot. The allocator still sees every distinct transition.
        let scope = if let Some(previous) = &self.last_scope
            && previous.date == date
            && previous.profile == profile
            && previous.values == values
        {
            previous.scope.clone()
        } else {
            let scope = allocator.assign_with_cluster(
                date,
                profile,
                [values[0], values[1], values[2]],
                values[3],
            )?;
            let step = ScopeCache {
                date: date.to_owned(),
                profile,
                values: values.map(str::to_owned),
                scope: scope.clone(),
            };

            if let Some(proof) = &mut self.allocation_proof
                && !proof.record(&step)
            {
                self.allocation_proof = None;
            }
            self.last_scope = Some(step);
            scope
        };
        row.partition = row.partition.with_scope(scope, 0);
        self.buffered = self.buffered.saturating_add(row.estimated_bytes());
        self.grouped
            .entry(row.partition.clone())
            .or_default()
            .push(row);
        if self.buffered >= BUFFER_BYTES {
            self.flush(dir, cancel)?;
        }
        Ok(())
    }
    fn flush(&mut self, dir: &Path, cancel: &CancellationToken) -> Result<(), AppError> {
        let mut grouped = std::mem::take(&mut self.grouped);
        let active = self
            .open
            .keys()
            .map(|(partition, _)| partition.clone())
            .collect::<BTreeSet<_>>();
        let mut keys = grouped.keys().cloned().collect::<Vec<_>>();
        keys.sort_by_key(|partition| (!active.contains(partition), partition.clone()));
        for partition in keys {
            let mut rows = grouped.remove(&partition).ok_or_else(invalid_source)?;
            let started = Instant::now();
            stable_rows(&mut rows, &self.sources)?;
            let (events, entities, coobs) = table_batches(&rows)?;
            if let Some(profile) = &self.profile {
                profile.record_row(started.elapsed());
            }
            self.inflight = events
                .get_array_memory_size()
                .saturating_add(entities.get_array_memory_size())
                .saturating_add(coobs.get_array_memory_size());
            if self.inflight > WRITER_MEMORY {
                return Err(AppError::Policy(
                    "direct row batch exceeds the bounded writer budget".into(),
                ));
            }
            for (kind, batch) in [
                (ArtifactKind::Events, events),
                (ArtifactKind::Entities, entities),
            ] {
                self.append(dir, &partition, kind, &batch, &rows, cancel)?;
            }
            self.append(
                dir,
                &partition,
                ArtifactKind::Coobservations,
                &coobs,
                &rows,
                cancel,
            )?;
        }
        self.buffered = 0;
        self.inflight = 0;
        Ok(())
    }
    fn append(
        &mut self,
        dir: &Path,
        partition: &Partition,
        kind: ArtifactKind,
        batch: &RecordBatch,
        records: &[RecordRow],
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        let started = Instant::now();
        let key = (partition.clone(), kind);
        let mut start = 0;
        while start < batch.num_rows() {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            self.reserve(dir, &key, &batch.slice(start, 1), cancel)?;
            let existing = &self.open.get(&key).ok_or_else(invalid_source)?.sources;
            let (end, sources) = bounded_rows(batch, start, Some(existing), |sources| {
                self.fits(&key, sources)
            })?;
            if end == start {
                if existing.is_empty() {
                    return Err(invalid_source());
                }
                self.close(&key, cancel)?;
                continue;
            }
            let row_start = start;
            let slice = batch.slice(start, end - start);
            start = end;
            self.clock += 1;
            let live = self.open.get_mut(&key).ok_or_else(invalid_source)?;
            live.sources.extend(sources);
            live.touched = self.clock;
            live.sink.append(&slice)?;
            if let Some((totals, budget)) = live
                .sink
                .packet_totals
                .as_mut()
                .zip(self.packet_budget.as_mut())
            {
                for row in records.get(row_start..end).ok_or_else(invalid_source)? {
                    totals.observe(
                        &row.text,
                        &row.hash,
                        row.index,
                        row.time,
                        self.packet_guard,
                        budget,
                    )?;
                }
            }
            if let Some(slot) = live.capture_slot
                && self.aggregate_guard.is_some()
                && !self.capture_failed
            {
                let capture = self.aggregate_capture.as_mut().ok_or_else(invalid_source);
                let result = capture.and_then(|capture| {
                    let rows = records.get(row_start..end).ok_or_else(invalid_source)?;
                    capture.append(rows, slot, live.captured_rows, cancel)
                });
                if result.is_ok() {
                    live.captured_rows += slice.num_rows() as u64;
                } else {
                    self.capture_failed = true;
                    self.aggregate_capture = None;
                }
            }
            let writer = live.sink.writer.as_ref().ok_or_else(invalid_source)?;
            if writer.flushed_row_groups().len() >= FINAL_ROW_GROUPS
                || writer.bytes_written() >= FINAL_FILE_BYTES
            {
                self.close(&key, cancel)?;
            }
            self.trim(cancel)?;
            self.measure_staging();
        }
        if let Some(profile) = &self.profile {
            profile.record_parquet(started.elapsed());
        }
        Ok(())
    }
    fn fits(&self, key: &Key, sources: &BTreeSet<EvidenceHash>) -> Result<bool, AppError> {
        use irmind_domain::{
            ArtifactPipelineV1, MappingBindingV1, MappingInputRefV1, SourceDecoderIdentityV1,
        };
        let live = self.open.get(key).ok_or_else(invalid_source)?;
        let parser = irmind_app::ParserIdentity {
            name: &self.parser.0,
            version: &self.parser.1,
        };
        let mut core = precise::manifest(&live.sink, &self.hash, parser, 1, &[0; 32])?;
        core.source_hashes = sources.iter().cloned().collect();
        let mapping = key
            .0
            .mapping_route()
            .and_then(|route| self.routes.get(route))
            .ok_or_else(invalid_source)?;
        let decoder = SourceDecoderIdentityV1::try_new(&self.parser.0, &self.parser.1)
            .map_err(|_| invalid_source())?;
        let zero = EvidenceHash::from_bytes([0; 32]);
        let bindings = sources
            .iter()
            .map(|source| {
                Ok(MappingBindingV1::new(
                    MappingInputRefV1::try_new(source.clone(), zero.clone(), 1)
                        .map_err(|_| invalid_source())?,
                    zero.clone(),
                    zero.clone(),
                    decoder.clone(),
                    mapping.clone(),
                ))
            })
            .collect::<Result<Vec<_>, AppError>>()?;
        let pipeline = ArtifactPipelineV1::mapped(bindings, 1).map_err(|_| invalid_source())?;
        Ok(irmind_domain::ParquetArtifactV3::try_new(core, pipeline).is_ok())
    }
    fn reserve(
        &mut self,
        dir: &Path,
        key: &Key,
        batch: &RecordBatch,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        if self.open.contains_key(key) {
            return Ok(());
        }
        if self.in_window && self.open.len() >= WINDOW_OPEN_FILES {
            return Err(AppError::Storage(
                "parallel Parquet descriptor budget exhausted".into(),
            ));
        }
        if self.open.len() >= OPEN_FILES {
            self.evict(cancel)?;
        }
        let segment = self.segments.entry(key.clone()).or_default();
        let mut partition = key.0.clone();
        partition.segment = *segment;
        *segment = segment.checked_add(1).ok_or_else(invalid_source)?;
        // Recheck the private parent at file creation even when callers reuse
        // the case path across many buffered rows.
        irmind_fs::private_dir(dir).map_err(super::storage)?;
        let mut sink = ArtifactSink::new(
            dir,
            &self.hash,
            partition,
            batch,
            key.1,
            self.profile.clone(),
            self.quota
                .as_ref()
                .map(crate::parquet_store::mapped::CaptureQuota::lease),
        )?;
        sink.packet_recipe = self.packet_budget.is_some();
        if sink.packet_recipe && key.1 == ArtifactKind::Events {
            sink.packet_totals = Some(PacketTotals::default());
        }
        let cloudtrail = key.1 == ArtifactKind::Events
            && self.aggregate_guard.is_some()
            && !self.capture_failed
            && self.parser.0 == "parser-json"
            && key
                .0
                .mapping_route()
                .and_then(|route| self.routes.get(route))
                .and_then(Option::as_ref)
                .is_some_and(|mapping| mapping.id() == "mapping-cloudtrail");
        if cloudtrail && self.aggregate_capture.is_none() {
            match Capture::new(dir, self.aggregate_filter.clone().unwrap_or_default()) {
                Ok(capture) => self.aggregate_capture = Some(capture),
                Err(_) => self.capture_failed = true,
            }
        }
        let capture_slot = (cloudtrail && !self.capture_failed).then(|| {
            let slot = self.capture_slots;
            self.capture_slots += 1;
            slot
        });
        self.open.insert(
            key.clone(),
            Live {
                sink,
                sources: BTreeSet::new(),
                touched: self.clock,
                capture_slot,
                captured_rows: 0,
            },
        );
        Ok(())
    }
    fn trim(&mut self, cancel: &CancellationToken) -> Result<(), AppError> {
        while self
            .open
            .values()
            .map(|live| {
                live.sink.writer.as_ref().map_or(0, |w| {
                    w.memory_size()
                        .saturating_add(w.flushed_row_groups().len() * 32 * 1024)
                })
            })
            .sum::<usize>()
            .saturating_add(self.buffered)
            .saturating_add(self.inflight)
            .saturating_add(
                self.aggregate_capture
                    .as_ref()
                    .map_or(0, Capture::memory_charge),
            )
            > WRITER_MEMORY
        {
            self.evict(cancel)?;
        }
        Ok(())
    }
    fn measure_staging(&self) {
        if let Some(profile) = &self.profile {
            use std::sync::atomic::Ordering;
            let closed = self.staged.iter().map(|a| a.manifest.size).sum::<u64>();
            let open = self
                .open
                .values()
                .filter_map(|live| live.sink.writer.as_ref())
                .map(|writer| writer.bytes_written() as u64)
                .sum::<u64>();
            profile.record_staging_peak(
                profile
                    .staging_live
                    .load(Ordering::Relaxed)
                    .saturating_add(closed)
                    .saturating_add(open),
            );
        }
    }
    fn evict(&mut self, cancel: &CancellationToken) -> Result<(), AppError> {
        let key = self
            .open
            .iter()
            .min_by_key(|(key, live)| (live.touched, *key))
            .map(|(key, _)| key.clone())
            .ok_or_else(invalid_source)?;
        self.close(&key, cancel)
    }
    fn close(&mut self, key: &Key, cancel: &CancellationToken) -> Result<(), AppError> {
        if let Some(live) = self.open.remove(key) {
            let output = finalize::finish_live(live, &self.hash, self.parser_identity(), cancel)?;
            self.record_finished(output)?;
        }
        Ok(())
    }

    fn parser_identity(&self) -> irmind_app::ParserIdentity<'_> {
        irmind_app::ParserIdentity {
            name: &self.parser.0,
            version: &self.parser.1,
        }
    }

    fn record_finished(&mut self, output: Option<StagedArtifact>) -> Result<(), AppError> {
        let Some(output) = output else {
            return Ok(());
        };
        if self.quota.is_some() {
            let bytes = captured_metadata_charge(&output.manifest)?;
            let required = self.staged_metadata_bytes.saturating_add(bytes);
            if required > CAPTURED_METADATA_BYTES {
                return Err(
                    irmind_app::FixedAppError::StorageCaseArtifactMetadataCapacity {
                        required,
                        available: CAPTURED_METADATA_BYTES,
                    }
                    .into(),
                );
            }
            self.staged_metadata_bytes = required;
        } else if self.staged.len() == MAX_UNRESERVED_ARTIFACTS {
            return Err(invalid_source());
        }
        self.staged.try_reserve(1).map_err(super::storage)?;
        self.staged.push(output);
        Ok(())
    }

    pub(in crate::parquet_store) fn finish_with_cloudtrail(
        mut self,
        dir: &Path,
        workers: usize,
        cancel: &CancellationToken,
    ) -> Result<(Vec<StagedArtifact>, Option<Scratch>), AppError> {
        self.flush(dir, cancel)?;
        let started = Instant::now();
        self.finish_partitions(workers, cancel)?;
        self.staged
            .sort_by(|a, b| a.manifest.path.cmp(&b.manifest.path));
        self.measure_staging();
        if let Some(profile) = &self.profile {
            let elapsed = started.elapsed();
            profile.record_parquet(elapsed);
            profile.record_partition_finalize(elapsed);
        }
        let scratch = if self.capture_failed {
            None
        } else {
            for file in &self.staged {
                if let Some(slot) = file.cloudtrail_capture_slot {
                    let Some(rows) = file.rows else { continue };
                    self.captured_files
                        .insert(slot, (file.manifest.sha256.as_str().into(), rows));
                }
            }
            self.aggregate_capture
                .and_then(|capture| capture.finish(self.captured_files).ok())
        };
        Ok((self.staged, scratch))
    }
}

// The physical manifest already counts paths and source hashes. Include
// space for V3 framing and the per-source signed mapping bindings as well.
// All temporary Parquet writes remain charged to the separate extent ledger.
fn captured_metadata_charge(
    manifest: &irmind_domain::V3PhysicalManifest,
) -> Result<usize, AppError> {
    let physical = manifest.encode().map_err(|_| invalid_source())?.len();
    Ok(physical
        .saturating_add(2048)
        .saturating_add(manifest.source_hashes.len().saturating_mul(2048))
        .min(32 * 1024))
}

#[cfg(test)]
mod allocation_tests {
    use super::*;
    use irmind_app::{PartitionLimits, PartitionProfile};

    #[test]
    fn captured_group_capacity_depends_on_descriptor_bytes() -> Result<(), AppError> {
        use irmind_domain::{
            ARTIFACT_V2_MAX_DATE_TUPLES, ARTIFACT_V2_PARTITION_POLICY, ARTIFACT_V2_SCOPE_KEYS,
            ARTIFACT_V2_STABLE_ORDER, ARTIFACT_V2_TIME_SEMANTICS, ArtifactPartitionV2,
            ArtifactSchemaV2,
        };

        let root = tempfile::tempdir().map_err(super::super::storage)?;
        let hash = EvidenceHash::from_bytes([7; 32]);
        let partition = ArtifactPartitionV2 {
            date: "2026-01-02".into(),
            key_set: ARTIFACT_V2_SCOPE_KEYS.into(),
            policy: ARTIFACT_V2_PARTITION_POLICY.into(),
            tuple_cap: ARTIFACT_V2_MAX_DATE_TUPLES,
            all_scope_overflow: false,
            scopes: Vec::new(),
        };
        let prefix = partition.path_prefix().map_err(|_| invalid_source())?;
        let artifact = |ordinal| StagedArtifact {
            rows: Some(1),
            cloudtrail_capture_slot: None,
            temporary: root.path().join(format!("{ordinal}.tmp")),
            reservation: None,
            manifest: irmind_domain::V3PhysicalManifest {
                path: format!("{prefix}{ordinal}.parquet"),
                size: 2_000,
                sha256: hash.clone(),
                parser_id: "parser-json".into(),
                parser_version: "json-v1".into(),
                schema: ArtifactSchemaV2::CommonEvents,
                partition: partition.clone(),
                source_hashes: vec![hash.clone()],
                time_semantics: ARTIFACT_V2_TIME_SEMANTICS.into(),
                stable_order: ARTIFACT_V2_STABLE_ORDER.into(),
                builder_version: "test".into(),
                superseded_hashes: Vec::new(),
            },
        };
        let mut writer = DirectWriting::new(
            hash.clone(),
            irmind_app::ParserIdentity {
                name: "parser-json",
                version: "json-v1",
            },
            BTreeMap::new(),
            None,
        )
        .with_capture_quota(Some(crate::parquet_store::mapped::CaptureQuota::new(
            root.path().to_owned(),
            1024,
            0,
        )));
        for index in 0..=MAX_UNRESERVED_ARTIFACTS {
            writer.record_finished(Some(artifact(index)))?;
        }
        assert_eq!(writer.staged.len(), MAX_UNRESERVED_ARTIFACTS + 1);
        writer.staged_metadata_bytes = CAPTURED_METADATA_BYTES;
        assert!(matches!(
            writer.record_finished(Some(artifact(MAX_UNRESERVED_ARTIFACTS + 1))),
            Err(AppError::Fixed(
                irmind_app::FixedAppError::StorageCaseArtifactMetadataCapacity { .. }
            ))
        ));
        assert_eq!(writer.staged.len(), MAX_UNRESERVED_ARTIFACTS + 1);
        Ok(())
    }

    #[test]
    fn rejects_a_tentative_partition_after_an_earlier_group_consumes_its_slot()
    -> Result<(), AppError> {
        let limits = PartitionLimits {
            account: 1,
            ..PartitionLimits::default()
        };
        let empty = Allocator::from_signed(&[], limits)?;
        let mut tentative = empty.clone();
        let date = "2026-01-01";
        let profile = PartitionProfile::CloudAccountRegion;
        let values = ["111122223333", "eu-west-1", "", ""];
        let scope = tentative.assign_with_cluster(
            date,
            profile,
            [values[0], values[1], values[2]],
            values[3],
        )?;
        let mut proof = AllocationProof::default();
        assert!(proof.record(&ScopeCache {
            date: date.into(),
            profile,
            values: values.map(str::to_owned),
            scope,
        }));
        assert!(proof.matches(&empty)?);

        let mut preceding_inventory = empty;
        preceding_inventory.assign_with_cluster(
            date,
            profile,
            ["333322221111", "eu-west-1", ""],
            "",
        )?;
        assert!(!proof.matches(&preceding_inventory)?);
        Ok(())
    }
}
