//! Bounded parser workers. Only the coordinator assigns signed partitions.
use super::super::super::local::stream;
use super::super::super::{
    AppError, BATCH_BYTES, BATCH_ROWS, CancellationToken, ParquetStore, ParseReport, RecordRow,
    SourceManifestV1, invalid_source,
};
use super::super::staging::{Input, MAX_STAGED_ROW, no_space, normalized_source_limit};
use irmind_app::MappedIngestRequest;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::time::Duration;

pub(in crate::parquet_store::partitioning) struct ParsedSource {
    pub(in crate::parquet_store::partitioning) mapping:
        irmind_app::source_mapping::DecodedSourceCommitmentV1,
    pub(in crate::parquet_store::partitioning) manifest: SourceManifestV1,
    pub(in crate::parquet_store::partitioning) report: ParseReport,
    pub(in crate::parquet_store::partitioning) sample_hash: [u8; 32],
}

pub(super) enum ProducedSource {
    Ordered(Box<ParsedSource>),
    NeedsSort {
        path: String,
        hash: irmind_domain::EvidenceHash,
    },
}

pub(super) struct ProducerOutput<'a> {
    pub(super) sender: &'a SyncSender<RowBatch>,
    pub(super) restart: &'a AtomicBool,
    pub(super) start: super::scheduling::Start,
}

pub(super) struct RowBatch {
    pub(super) rows: Vec<RecordRow>,
    pub(super) hash: irmind_domain::EvidenceHash,
}

impl ParquetStore {
    pub(super) fn produce_ordered_rows(
        &self,
        mut input: Input,
        request: &MappedIngestRequest<'_>,
        cancel: &CancellationToken,
        output: ProducerOutput<'_>,
    ) -> Result<ProducedSource, AppError> {
        let ProducerOutput {
            sender,
            restart,
            start,
        } = output;
        let copied = request.copy_original;
        let (metadata, hash, size) = input.initial_hash(cancel, self.profile.as_deref())?;
        start.wait(cancel)?;
        let stage = self
            .profile
            .as_ref()
            .map(|p| p.measure(super::super::super::PartitionPhase::Stage));
        let value = irmind_domain::EvidenceHash::parse(&irmind_app::hex(&hash))
            .map_err(|_| invalid_source())?;
        let sample = input.source_sample()?;
        let mut rows = RowBuffer::new(
            sender,
            input.budget,
            value.clone(),
            cancel,
            restart,
            self.profile.as_deref(),
        );
        let mut stopped_for_restart = false;
        let mut mapping = None;
        let tuple_reservation = input.reserve_staging();
        let result = self
            .decode_mapped(
                request.case_id,
                &mut stream::VerifiedInput {
                    private_capture: input.has_private_capture(),
                    capture_expansion: None,
                    tuple_reservation,
                    source: &mut input.file,
                    sample: &sample,
                    relative_path: &input.path,
                    hash,
                    hash_value: &value,
                    size,
                    cancel,
                    parser: request.parser,
                    decode_budget: input.decode_budget,
                },
                (request.cloudtrail_guard, request.native_guard),
                &mut |row| rows.emit(row, &mut stopped_for_restart),
            )
            .and_then(|(report, decoded)| {
                mapping = Some(decoded);
                let finished = rows.finish();
                if finished.is_err() && restart.load(Ordering::Acquire) && !cancel.is_cancelled() {
                    stopped_for_restart = true;
                }
                finished?;
                if (report.accepted == 0 && report.evtx.is_none())
                    || report.accepted != rows.accepted
                {
                    return Err(invalid_source());
                }
                input.verify_after_decode(&metadata, &value)?;
                Ok(report)
            });
        let report = completed_report(result, stopped_for_restart, cancel)?;
        if report.is_none() {
            return Ok(ProducedSource::NeedsSort {
                path: input.path,
                hash: value,
            });
        }
        drop(rows);
        drop(stage);
        Ok(ProducedSource::Ordered(Box::new(ParsedSource {
            mapping: mapping.ok_or_else(invalid_source)?,
            manifest: Self::source_manifest(&input.path, &metadata, size, value, copied)?,
            report: report.ok_or_else(invalid_source)?,
            sample_hash: irmind_app::sha256(&sample),
        })))
    }
}

fn completed_report(
    result: Result<ParseReport, AppError>,
    stopped_for_restart: bool,
    cancel: &CancellationToken,
) -> Result<Option<ParseReport>, AppError> {
    match result {
        Ok(report) => Ok(Some(report)),
        Err(AppError::Cancelled) if stopped_for_restart && !cancel.is_cancelled() => Ok(None),
        Err(error) => Err(error),
    }
}

struct RowBuffer<'a> {
    profile: Option<&'a crate::parquet_store::ParquetProfile>,
    sender: &'a SyncSender<RowBatch>,
    cancel: &'a CancellationToken,
    restart: &'a AtomicBool,
    rows: Vec<RecordRow>,
    bytes: usize,
    encoded: u64,
    budget: u64,
    accepted: usize,
    previous: Option<irmind_domain::StableRecordKey<'static>>,
    disordered: bool,
    hash: irmind_domain::EvidenceHash,
}

impl<'a> RowBuffer<'a> {
    fn new(
        sender: &'a SyncSender<RowBatch>,
        budget: u64,
        hash: irmind_domain::EvidenceHash,
        cancel: &'a CancellationToken,
        restart: &'a AtomicBool,
        profile: Option<&'a crate::parquet_store::ParquetProfile>,
    ) -> Self {
        Self {
            profile,
            sender,
            cancel,
            restart,
            rows: Vec::new(),
            bytes: 0,
            encoded: 0,
            budget,
            accepted: 0,
            previous: None,
            disordered: false,
            hash,
        }
    }

    fn emit(&mut self, row: RecordRow, stopped_for_restart: &mut bool) -> Result<(), AppError> {
        if self.cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        if self.restart.load(Ordering::Acquire) {
            *stopped_for_restart = true;
            return Err(AppError::Cancelled);
        }
        let result = self.push(row);
        if self.disordered {
            self.restart.store(true, Ordering::Release);
        }
        if result
            .as_ref()
            .is_err_and(|error| matches!(error, AppError::Cancelled))
            && self.restart.load(Ordering::Acquire)
            && !self.cancel.is_cancelled()
        {
            *stopped_for_restart = true;
        }
        result
    }

    fn push(&mut self, row: RecordRow) -> Result<(), AppError> {
        let key = row.sort_key();
        if let Some(old) = self.previous
            && irmind_domain::compare_record_keys(old, key, false)
                .map_err(|_| invalid_source())?
                .is_gt()
        {
            self.disordered = true;
            return Err(AppError::Cancelled);
        }
        self.previous = Some(key);
        // Preserve the existing per-row and per-source normalized-size limits
        // without allocating or writing a serialized copy of every record.
        let mut counter = EncodedSize(1);
        serde_json::to_writer(&mut counter, &row).map_err(|_| no_space())?;
        self.encoded = self.encoded.checked_add(counter.0).ok_or_else(no_space)?;
        if self.encoded > self.budget {
            return Err(normalized_source_limit(self.encoded, self.budget));
        }
        self.accepted = self.accepted.checked_add(1).ok_or_else(invalid_source)?;
        self.bytes = self.bytes.saturating_add(row.estimated_bytes());
        self.rows.push(row);
        if self.bytes >= BATCH_BYTES || self.rows.len() >= BATCH_ROWS {
            self.finish()?;
        }
        Ok(())
    }

    fn finish(&mut self) -> Result<(), AppError> {
        if !self.rows.is_empty() {
            let mut batch = RowBatch {
                rows: std::mem::take(&mut self.rows),
                hash: self.hash.clone(),
            };
            loop {
                if self.cancel.is_cancelled() || self.restart.load(Ordering::Acquire) {
                    return Err(AppError::Cancelled);
                }
                match self.sender.try_send(batch) {
                    Ok(()) => break,
                    Err(TrySendError::Disconnected(_)) => return Err(AppError::Cancelled),
                    Err(TrySendError::Full(value)) => {
                        batch = value;
                        let started = std::time::Instant::now();
                        std::thread::sleep(Duration::from_millis(10));
                        if let Some(profile) = self.profile {
                            profile.record_concurrency(
                                crate::parquet_store::profile::ConcurrencyPhase::ProducerQueue,
                                started.elapsed(),
                            );
                        }
                    }
                }
            }
        }
        self.bytes = 0;
        Ok(())
    }
}

struct EncodedSize(u64);
impl Write for EncodedSize {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(bytes.len() as u64);
        if self.0 > MAX_STAGED_ROW {
            return Err(std::io::Error::other(
                "normalized record size limit exceeded",
            ));
        }
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn only_an_internally_initiated_stop_can_restart_a_source() {
        let cancel = CancellationToken::new();
        assert!(matches!(
            completed_report(Err(AppError::Cancelled), false, &cancel),
            Err(AppError::Cancelled)
        ));
        assert!(
            completed_report(Err(AppError::Cancelled), true, &cancel)
                .unwrap()
                .is_none()
        );
        cancel.cancel();
        assert!(matches!(
            completed_report(Err(AppError::Cancelled), true, &cancel),
            Err(AppError::Cancelled)
        ));
    }

    #[test]
    fn direct_rows_keep_the_existing_normalized_size_limits_and_error() {
        let mut counter = EncodedSize(MAX_STAGED_ROW);
        assert!(counter.write_all(b"x").is_err());
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        let hash = irmind_domain::EvidenceHash::parse(&"a".repeat(64)).unwrap();
        let row = RecordRow::from_partitioned(
            &irmind_app::IndexedGraphRecord {
                record: irmind_app::GraphRecord {
                    index: 0,
                    at: String::new(),
                    event: "Read".into(),
                    text: "{}".into(),
                    entities: vec![],
                    relations: vec![],
                },
                time: None,
                source_offset: None,
            },
            &hash,
        )
        .unwrap();
        let cancel = CancellationToken::new();
        let restart = AtomicBool::new(false);
        let mut buffer = RowBuffer::new(&sender, 0, hash, &cancel, &restart, None);
        let required = serde_json::to_vec(&row).unwrap().len() as u64 + 1;
        let error = buffer.push(row).unwrap_err();
        assert!(matches!(
            error,
            AppError::Fixed(irmind_app::FixedAppError::StorageNormalizedSourceLimit {
                required: bytes,
                allowance: 0,
            }) if bytes == required
        ));
        assert!(
            error
                .to_string()
                .contains("Split the input at record boundaries")
        );
        assert!(receiver.try_recv().is_err());
    }
}

#[cfg(test)]
#[path = "normalized_profile.rs"]
mod normalized_profile;
