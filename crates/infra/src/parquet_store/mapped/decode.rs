use super::super::{
    AppError, CaseId, HashingReader, ParquetStore, RecordRow, invalid_source, storage,
};
use crate::parquet_store::local::stream::VerifiedInput;
use irmind_app::source_mapping::{
    DecodeInput, DecodedSourceCommitmentV1, MappingCatalog, SourceFileInput, SourceInput,
    SourceMetadata, SourceRecordAccumulator, SourceReferenceV1, decode_source_time_context,
};
use std::io::{Seek, SeekFrom, Write};

#[derive(Clone, Copy)]
enum TupleStorage {
    Checked,
    Reserved,
    Discard,
}

impl ParquetStore {
    pub(in crate::parquet_store) fn decode_mapped(
        &self,
        case: &CaseId,
        input: &mut VerifiedInput<'_>,
        emit: &mut dyn FnMut(RecordRow) -> Result<(), AppError>,
    ) -> Result<(irmind_app::ParseReport, DecodedSourceCommitmentV1), AppError> {
        self.decode_mapped_with_spool(case, input, emit, TupleStorage::Checked)
            .and_then(require_commitment)
    }

    pub(in crate::parquet_store) fn decode_mapped_reserved(
        &self,
        case: &CaseId,
        input: &mut VerifiedInput<'_>,
        emit: &mut dyn FnMut(RecordRow) -> Result<(), AppError>,
    ) -> Result<(irmind_app::ParseReport, DecodedSourceCommitmentV1), AppError> {
        self.decode_mapped_with_spool(case, input, emit, TupleStorage::Reserved)
            .and_then(require_commitment)
    }

    pub(in crate::parquet_store) fn measure_mapped(
        &self,
        case: &CaseId,
        input: &mut VerifiedInput<'_>,
        emit: &mut dyn FnMut(RecordRow) -> Result<(), AppError>,
    ) -> Result<irmind_app::ParseReport, AppError> {
        self.decode_mapped_with_spool(case, input, emit, TupleStorage::Discard)
            .map(|(report, _)| report)
    }

    fn decode_mapped_with_spool(
        &self,
        case: &CaseId,
        input: &mut VerifiedInput<'_>,
        emit: &mut dyn FnMut(RecordRow) -> Result<(), AppError>,
        mode: TupleStorage,
    ) -> Result<(irmind_app::ParseReport, Option<DecodedSourceCommitmentV1>), AppError> {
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
        let mut tuple_disk = crate::parquet_store::partitioning::temporary::DiskLease::new(
            if matches!(mode, TupleStorage::Discard) {
                None
            } else {
                self.profile.clone()
            },
        );
        let mut tuples = match mode {
            TupleStorage::Checked => Some(
                self.create_private_object_spool(
                    case,
                    input
                        .decode_budget
                        .packet_ceiling()
                        .unwrap_or_else(|| input.size.min(10_000_000))
                        .checked_mul(49)
                        .ok_or_else(invalid_source)?,
                )?,
            ),
            TupleStorage::Reserved => Some(self.create_reserved_object_spool(case)?),
            TupleStorage::Discard => None,
        };
        let routes = projection_routes(&catalog)?;
        let mut acc = SourceRecordAccumulator::new(metadata, id, input.size, &catalog)?;
        let mut discard = std::io::sink();
        let mut file = tuples
            .as_mut()
            .map(|f| std::io::BufWriter::new(f.as_file_mut()));
        let spool = match &mut file {
            Some(writer) => writer as &mut dyn Write,
            None => &mut discard,
        };
        let report = super::prepare::decode_projected(
            self,
            input,
            decoder,
            metadata,
            &routes,
            super::prepare::OrderedOutput {
                acc: &mut acc,
                spool,
                disk: &mut tuple_disk,
                emit,
            },
        )?;
        spool.flush().map_err(storage)?;
        drop(file);
        let Some(mut tuples) = tuples else {
            return Ok((report, None));
        };
        let _timer = self
            .profile
            .as_ref()
            .map(|p| p.mapping_timer(super::super::profile::MappingPhase::InputCommit));
        let commitment = acc.finish(tuples.as_file_mut(), &report)?;
        Ok((report, Some(commitment)))
    }
}
fn require_commitment(
    (report, commitment): (irmind_app::ParseReport, Option<DecodedSourceCommitmentV1>),
) -> Result<(irmind_app::ParseReport, DecodedSourceCommitmentV1), AppError> {
    Ok((report, commitment.ok_or_else(invalid_source)?))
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
        let mut reader = HashingReader::new(&mut *input.source);
        let mut callback_failed = false;
        let result = decoder.decode_with_budget(
            DecodeInput::Reader(SourceInput {
                metadata,
                reader: &mut reader,
            }),
            input.decode_budget,
            &mut |record| {
                let outcome = emit(Some(record));
                if outcome.is_err() {
                    callback_failed = true;
                }
                outcome
            },
        );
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
        )?;
        reader.drain(input.cancel)?;
        let size = reader.bytes;
        check_hash(reader.finish(), size, input)?;
        report
    };
    Ok(report)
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
        Err(AppError::Fixed(irmind_app::FixedAppError::PcapPacketLimit)) if !callback_failed => {
            return Err(rejected(
                relative_path,
                sample,
                irmind_app::SourceFailureReason::Limit,
                vec!["pcap:packet-count".into()],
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
