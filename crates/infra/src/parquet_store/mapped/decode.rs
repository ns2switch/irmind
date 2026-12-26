pub(in crate::parquet_store) mod capture_spool;
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod capture_tests;
#[cfg(test)]
mod deferred_json;

use super::super::{
    AppError, CaseId, HashingReader, ParquetStore, RecordRow, invalid_source, storage,
};
use crate::parquet_store::local::stream::VerifiedInput;
use irmind_app::source_mapping::{
    DecodeInput, DecodedSourceCommitmentV1, MappingCatalog, SourceFileInput, SourceInput,
    SourceMetadata, SourceRecordAccumulator, SourceReferenceV1, decode_source_time_context,
};
use std::io::{Seek, SeekFrom};

impl ParquetStore {
    pub(in crate::parquet_store) fn decode_mapped(
        &self,
        case: &CaseId,
        input: &mut VerifiedInput<'_>,
        (guard, native_guard): irmind_app::mapped_ingest::EvidenceGuards<'_>,
        emit: &mut dyn FnMut(RecordRow) -> Result<(), AppError>,
    ) -> Result<(irmind_app::ParseReport, DecodedSourceCommitmentV1), AppError> {
        let catalog = self.mapping_catalog.as_deref().ok_or_else(invalid_source)?;
        let parser = input.parser;
        let logical = parser.logical_source(input.relative_path);
        let reference = match &self.capture_origin {
            Some(origin) => origin.reference(case, logical, input.hash)?,
            None => SourceReferenceV1::file(logical).map_err(|_| invalid_source())?,
        };
        let time = decode_source_time_context(input.parser.timestamp_context())?;
        let metadata = SourceMetadata {
            source: &reference,
            evidence_hash: input.hash,
            time_context: time.as_ref(),
            cluster_context: input.parser.cluster_context(),
            cancel: input.cancel,
        };
        let id = parser.identity_for_source(input.relative_path)?;
        let catalog = catalog.for_decoder(id);
        let decoder = catalog
            .decoder(id.name, id.version)
            .map_err(AppError::from)?;
        let mut reservation = input.tuple_reservation.take();
        let mut tuple_disk =
            crate::parquet_store::partitioning::temporary::DiskLease::new(self.profile.clone());
        let tuple_allowance = if reservation.is_some() {
            0
        } else {
            input
                .size
                .min(10_000_000)
                .checked_mul(49)
                .ok_or_else(invalid_source)?
        };
        let mut tuples = self.create_private_object_spool(case, tuple_allowance)?;
        let routes = projection_routes(&catalog)?;
        let mut acc = SourceRecordAccumulator::new(metadata, id, input.size, &catalog)?;
        let mut tuple_spool = super::prepare::TupleSpool {
            writer: std::io::BufWriter::new(tuples.as_file_mut()),
            reservation: reservation.as_mut(),
            bytes: 0,
            disk: &mut tuple_disk,
        };
        let aggregate = guard.and_then(|guard| {
            self.cloudtrail_operation_filter(case).map(|filter| {
                crate::parquet_store::scan::event_query::cloudtrail_hourly::filter::Preparation {
                    filter,
                    guard,
                }
            })
        });
        let native_guard = self
            .native_index
            .then(|| {
                native_guard.and_then(|guard| {
                    crate::parquet_store::native_index::Preparation::new(guard, decoder)
                })
            })
            .flatten();
        let report = super::prepare::decode_projected(
            self,
            input,
            decoder,
            metadata,
            &routes,
            aggregate.as_ref(),
            native_guard.as_ref(),
            super::prepare::OrderedOutput {
                acc: &mut acc,
                spool: &mut tuple_spool,
                emit,
            },
        )?;
        tuple_spool.finish()?;
        drop(tuple_spool);
        let _timer = self
            .profile
            .as_ref()
            .map(|p| p.mapping_timer(super::super::profile::MappingPhase::InputCommit));
        let commitment = acc.finish(tuples.as_file_mut(), &report)?;
        Ok((report, commitment))
    }
}
pub(super) fn decode_source(
    input: &mut VerifiedInput<'_>,
    decoder: &dyn irmind_app::SourceDecoder,
    metadata: SourceMetadata<'_>,
    emit: &mut dyn FnMut(
        Option<irmind_domain::Tainted<irmind_domain::SourceRecordV1>>,
    ) -> Result<(), AppError>,
) -> Result<irmind_app::ParseReport, AppError> {
    let logical = metadata.source.reference();
    input.source.seek(SeekFrom::Start(0)).map_err(storage)?;
    let report = if decoder.needs_random_access(logical, input.sample) {
        let mut callback_failed = false;
        let result = decoder.decode_with_budget(
            DecodeInput::File(SourceFileInput {
                metadata,
                file: input.source,
            }),
            input.decode_budget,
            &mut |record| {
                let result = emit(Some(record));
                callback_failed |= result.is_err();
                result
            },
        );
        // A failed decoder may stop its callbacks through cancellation. Do not
        // replace its concrete failure by flushing cancelled pending work.
        if !callback_failed && !input.cancel.is_cancelled() {
            let pending = emit(None);
            callback_failed |= pending.is_err();
            pending?;
        }
        let report = source_result(
            input.relative_path,
            input.sample,
            input.cancel.is_cancelled(),
            result,
            callback_failed,
        )?;
        let (hash, size) = ParquetStore::hash_reader(input.source, input.cancel)?;
        check_hash(hash, size, input)?;
        report
    } else {
        let captured = decode_reader_capture(input, decoder, metadata, emit)?;
        check_hash(captured.sha256, captured.size, input)?;
        captured.report
    };
    Ok(report)
}

/// The decoder and digest consume the same compressed bytes. Callers must
/// validate the open file identity before admitting the returned capture.
struct CapturedDecode {
    report: irmind_app::ParseReport,
    sha256: [u8; 32],
    size: u64,
}

fn decode_reader_capture(
    input: &mut VerifiedInput<'_>,
    decoder: &dyn irmind_app::SourceDecoder,
    metadata: SourceMetadata<'_>,
    emit: &mut dyn FnMut(
        Option<irmind_domain::Tainted<irmind_domain::SourceRecordV1>>,
    ) -> Result<(), AppError>,
) -> Result<CapturedDecode, AppError> {
    let mut reader = HashingReader::new(&mut *input.source);
    let mut callback_failed = false;
    let mut forward = |record| {
        let outcome = emit(Some(record));
        callback_failed |= outcome.is_err();
        outcome
    };
    let stream = SourceInput {
        metadata,
        reader: &mut reader,
    };
    let result = if input.private_capture {
        decoder
            .decode_capture(stream, input.decode_budget, &mut forward)
            .map(|(report, expansion)| {
                input.capture_expansion = Some(expansion);
                report
            })
    } else {
        decoder.decode_with_budget(
            DecodeInput::Reader(stream),
            input.decode_budget,
            &mut forward,
        )
    };
    if !callback_failed && !input.cancel.is_cancelled() {
        let pending = emit(None);
        callback_failed |= pending.is_err();
        pending?;
    }
    if reader.io_failed {
        return Err(storage("source read failed"));
    }
    let report = source_result(
        input.relative_path,
        input.sample,
        input.cancel.is_cancelled(),
        result,
        callback_failed,
    );
    let authenticate_rejected_capture =
        input.private_capture && !callback_failed && !input.cancel.is_cancelled();
    match report {
        Err(error) if !authenticate_rejected_capture => Err(error),
        report => {
            reader.drain(input.cancel)?;
            let size = reader.bytes;
            let sha256 = reader.finish();
            // A corrupted capture can also break the gzip trailer or JSON.
            // Classify its byte mismatch before attributing failure to the original.
            if input.private_capture && report.is_err() {
                check_hash(sha256, size, input)?;
            }
            Ok(CapturedDecode {
                report: report?,
                size,
                sha256,
            })
        }
    }
}
fn source_result(
    relative_path: &str,
    sample: &[u8],
    cancelled: bool,
    result: Result<irmind_app::ParseReport, AppError>,
    callback_failed: bool,
) -> Result<irmind_app::ParseReport, AppError> {
    if callback_failed && result.is_ok() {
        return Err(invalid_source());
    }
    let report = match result {
        Err(AppError::Fixed(irmind_app::FixedAppError::SourceFormat)) if !callback_failed => {
            return Err(rejected(
                relative_path,
                sample,
                irmind_app::SourceFailureReason::Format,
                vec![],
            )?);
        }
        Err(AppError::Fixed(irmind_app::FixedAppError::EvtxSourceFormat(reason)))
            if !callback_failed =>
        {
            return Err(rejected(
                relative_path,
                sample,
                irmind_app::SourceFailureReason::Format,
                vec![format!("evtx:{}", reason.code())],
            )?);
        }
        Err(AppError::Fixed(irmind_app::FixedAppError::SourceLimit)) if !callback_failed => {
            return Err(rejected(
                relative_path,
                sample,
                irmind_app::SourceFailureReason::Limit,
                vec![],
            )?);
        }
        Err(AppError::Cancelled) if !callback_failed && !cancelled => {
            return Err(rejected(
                relative_path,
                sample,
                irmind_app::SourceFailureReason::Cancelled,
                vec![],
            )?);
        }
        other => other?,
    };
    if report.accepted == 0 && report.evtx.is_none() {
        return Err(rejected(
            relative_path,
            sample,
            irmind_app::SourceFailureReason::Format,
            report.samples.clone(),
        )?);
    }
    Ok(report)
}
fn check_hash(hash: [u8; 32], size: u64, input: &VerifiedInput<'_>) -> Result<(), AppError> {
    if hash != input.hash || size != input.size {
        return Err(AppError::EvidenceMismatch(input.hash_value.as_str().into()));
    }
    Ok(())
}
pub(in crate::parquet_store) fn projection_routes(
    catalog: &MappingCatalog,
) -> Result<std::collections::BTreeMap<Option<irmind_domain::MappingIdentityV1>, String>, AppError>
{
    let snapshots = catalog.snapshots().map_err(AppError::from)?;
    let references = snapshots
        .iter()
        .map(irmind_domain::MappingSnapshotV1::reference)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid_source())?;
    let catalog_id =
        irmind_domain::mapping_catalog_commitment(&references).map_err(|_| invalid_source())?;
    Ok(std::iter::once(None)
        .chain(snapshots.iter().map(|s| Some(s.mapping().clone())))
        .map(|mapping| {
            let route = route_token(&catalog_id, mapping.as_ref());
            (mapping, route)
        })
        .collect())
}
fn route_token(
    catalog: &irmind_domain::EvidenceHash,
    mapping: Option<&irmind_domain::MappingIdentityV1>,
) -> String {
    let mut bytes = b"irmind-mapped-route-v1\0".to_vec();
    bytes.extend_from_slice(catalog.as_str().as_bytes());
    bytes.push(u8::from(mapping.is_some()));
    if let Some(identity) = mapping {
        for field in [
            identity.id(),
            identity.version(),
            identity.target(),
            identity.implementation().as_str(),
        ] {
            bytes.extend_from_slice(&(field.len() as u64).to_be_bytes());
            bytes.extend_from_slice(field.as_bytes());
        }
    }
    irmind_app::hex(&irmind_app::sha256(&bytes))
}

fn rejected(
    relative_path: &str,
    sample: &[u8],
    reason: irmind_app::SourceFailureReason,
    mut samples: Vec<String>,
) -> Result<AppError, AppError> {
    if samples.is_empty() {
        samples.push(
            String::from_utf8_lossy(&sample[..sample.len().min(256)])
                .chars()
                .flat_map(char::escape_default)
                .take(256)
                .collect(),
        );
    }
    Ok(AppError::SourceFailure(
        irmind_app::RejectedSource::try_new(relative_path.into(), reason, samples)?,
    ))
}
