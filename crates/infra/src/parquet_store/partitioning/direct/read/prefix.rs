//! Keep a small prefix in memory so a short order break can spill in one pass.
use super::{
    AppError, CancellationToken, EvidenceHash, Initial, Input, MappedIngestRequest, ParquetStore,
    Plan, RecordRow, StagedSource, VerifiedInput, invalid_source,
};
use crate::parquet_store::{
    BATCH_BYTES, BATCH_ROWS, mapped::ExtentLease, partitioning::staging::RowSpool,
};

pub(super) fn plan_source(
    store: &ParquetStore,
    request: &MappedIngestRequest<'_>,
    mut input: Input,
    initial: Initial,
    hash: EvidenceHash,
    cancel: &CancellationToken,
) -> Result<Plan, AppError> {
    let _stage = store
        .profile
        .as_ref()
        .map(|p| p.measure(crate::parquet_store::PartitionPhase::Stage));
    let sample = input.source_sample()?;
    let mut prefix = Prefix {
        rows: Some(Vec::new()),
        bytes: 0,
        previous: None,
        spool: None,
        must_replay: false,
        reservation: input.reserve_staging(),
    };
    let tuple_reservation = input.reserve_staging();
    let (report, mapping) = match store.decode_mapped(
        request.case_id,
        &mut VerifiedInput {
            private_capture: input.has_private_capture(),
            capture_expansion: None,
            tuple_reservation,
            source: &mut input.file,
            sample: &sample,
            relative_path: &input.path,
            hash: initial.1,
            hash_value: &hash,
            size: initial.2,
            cancel,
            parser: request.parser,
            decode_budget: input.decode_budget,
        },
        (request.cloudtrail_guard, request.native_guard),
        &mut |row| prefix.push(row, store, request.case_id, input.budget, cancel),
    ) {
        Err(AppError::Cancelled) if prefix.must_replay && !cancel.is_cancelled() => {
            return store
                .stage_hashed_source(
                    request.case_id,
                    input,
                    request.parser,
                    (request.copy_original, request.native_guard),
                    cancel,
                    initial,
                )
                .map(|source| Plan::Sorted(Box::new(source)));
        }
        other => other?,
    };
    let Some(spool) = prefix.spool else {
        return Ok(Plan::Stream(input, hash));
    };
    let completed = spool.finish(report.accepted)?;
    input.verify_after_decode(&initial.0, &hash)?;
    let manifest = ParquetStore::source_manifest(
        &input.path,
        &initial.0,
        initial.2,
        hash,
        request.copy_original,
    )?;
    Ok(Plan::Sorted(Box::new(StagedSource {
        mapping,
        spool: completed.file,
        manifest,
        report,
        sample_hash: irmind_app::sha256(&sample),
        normalized_hash: completed.hash,
        needs_sort: true,
        disk: completed.disk,
        reservation: completed.reservation,
    })))
}

struct Prefix {
    rows: Option<Vec<RecordRow>>,
    bytes: usize,
    previous: Option<irmind_domain::StableRecordKey<'static>>,
    spool: Option<RowSpool>,
    must_replay: bool,
    reservation: Option<ExtentLease>,
}

impl Prefix {
    fn push(
        &mut self,
        row: RecordRow,
        store: &ParquetStore,
        case: &irmind_domain::CaseId,
        budget: u64,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        if let Some(spool) = &mut self.spool {
            return spool.push(&row);
        }
        let key = row.sort_key();
        if let Some(previous) = self.previous
            && irmind_domain::compare_record_keys(previous, key, false)
                .map_err(|_| invalid_source())?
                .is_gt()
        {
            let Some(rows) = self.rows.take() else {
                self.must_replay = true;
                return Err(AppError::Cancelled);
            };
            let mut spool = RowSpool::new(store, case, budget, self.reservation.take())?;
            for buffered in &rows {
                if cancel.is_cancelled() {
                    return Err(AppError::Cancelled);
                }
                spool.push(buffered)?;
            }
            spool.push(&row)?;
            self.spool = Some(spool);
            return Ok(());
        }
        self.previous = Some(key);
        if let Some(rows) = &mut self.rows {
            self.bytes = self.bytes.saturating_add(
                row.estimated_bytes()
                    .saturating_mul(2)
                    .saturating_add(std::mem::size_of::<RecordRow>() * 2),
            );
            if self.bytes > BATCH_BYTES || rows.len() >= BATCH_ROWS {
                self.rows = None;
            } else {
                rows.push(row);
            }
        }
        Ok(())
    }
}
