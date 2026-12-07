use super::super::local::{stream, verify_source_unchanged};
use super::super::{
    AppError, CancellationToken, CaseId, File, HashingReader, ParquetStore, ParseReport, Path,
    RecordRow, SourceManifestV1, StreamingEventParser, invalid_source, storage,
};
use super::temporary::DiskLease;
use irmind_app::source_mapping::{
    DecodeBudget, NormalizedExpansionProfile, NormalizedSourceBudget,
};
use std::io::{Read, Seek, SeekFrom};
mod row_spool;
pub(super) use row_spool::RowSpool;

const EXPANSION_RESERVATION: u64 = 16;
const MARGIN: u64 = 64 * 1024 * 1024;
pub(super) const MAX_STAGED_ROW: u64 = 64 * 1024 * 1024;

#[derive(Clone, Copy)]
pub(super) struct SourceReservation {
    pub(super) normalized_bytes: u64,
    pub(super) decoded_byte_ceiling: Option<u64>,
    pub(super) packets: Option<u64>,
    pub(super) packet_staging: Option<(u64, bool)>,
    pub(super) ordered_parquet_measured: bool,
    pub(super) storage_measured: bool,
    pub(super) preflight_hash: Option<[u8; 32]>,
}

pub(super) struct Input {
    pub file: File,
    pub path: String,
    pub budget: u64,
    pub(super) storage_measured: bool,
    pub(super) decode_budget: irmind_app::source_mapping::DecodeBudget,
    pub(super) preflight_hash: Option<[u8; 32]>,
}

pub(super) struct StagedSource {
    pub mapping: irmind_app::source_mapping::DecodedSourceCommitmentV1,
    pub spool: tempfile::NamedTempFile,
    pub manifest: SourceManifestV1,
    pub report: ParseReport,
    pub sample_hash: [u8; 32],
    pub normalized_hash: [u8; 32],
    pub needs_sort: bool,
    pub disk: DiskLease,
}

impl ParquetStore {
    #[cfg(test)]
    pub(super) fn staging_inputs(
        &self,
        case: &CaseId,
        root: &Path,
        paths: &[String],
    ) -> Result<Vec<Input>, AppError> {
        self.staging_inputs_reserved(case, root, paths, None, &CancellationToken::new())
    }
    pub(super) fn staging_inputs_reserved(
        &self,
        case: &CaseId,
        root: &Path,
        paths: &[String],
        budgets: Option<&std::collections::BTreeMap<String, SourceReservation>>,
        cancel: &CancellationToken,
    ) -> Result<Vec<Input>, AppError> {
        let mut inputs = Vec::new();
        let mut required = MARGIN;
        for path in paths {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            let file = Self::open_source(root, path)?;
            let physical = file.metadata().map_err(storage)?.len();
            let reservation = match budgets {
                Some(budgets) => *budgets.get(path).ok_or_else(invalid_source)?,
                None => SourceReservation {
                    normalized_bytes: standard_allowance(physical)?,
                    decoded_byte_ceiling: None,
                    packets: None,
                    packet_staging: None,
                    ordered_parquet_measured: false,
                    storage_measured: false,
                    preflight_hash: None,
                },
            };
            let row_ceiling = if reservation.packets.is_some() {
                reservation
                    .normalized_bytes
                    .checked_sub(MAX_STAGED_ROW)
                    .ok_or_else(no_space)?
            } else {
                reservation.normalized_bytes
            };
            if !reservation.storage_measured {
                required = required.checked_add(row_ceiling).ok_or_else(no_space)?;
            }
            inputs.push(Input {
                file,
                path: path.clone(),
                budget: row_ceiling,
                storage_measured: reservation.storage_measured,
                decode_budget: DecodeBudget::sequential()
                    .with_decoded_byte_ceiling(reservation.decoded_byte_ceiling)
                    .with_packet_ceiling(reservation.packets),
                preflight_hash: reservation.preflight_hash,
            });
        }
        let dir = self.spool_dir(case)?;
        if inputs.iter().any(|input| !input.storage_measured) {
            check_space(fs4::available_space(&dir).map_err(storage)?, required)?;
        }
        Ok(inputs)
    }
    pub(super) fn normalized_allowance(
        &self,
        file: &mut File,
        parser: &dyn StreamingEventParser,
        path: &str,
        cancel: &CancellationToken,
    ) -> Result<(u64, SourceReservation), AppError> {
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        let physical = file.metadata().map_err(storage)?.len();
        let id = parser.identity_for_source(path)?;
        let decoder = self
            .mapping_catalog
            .as_ref()
            .ok_or_else(invalid_source)?
            .decoder(id.name, id.version)
            .map_err(AppError::from)?;
        file.rewind().map_err(storage)?;
        let (result, preflight_hash) = match (id.name, id.version) {
            ("parser-pcap", "pcap-source-v1")
                if physical > NormalizedSourceBudget::MAX_DECODED_BYTES =>
            {
                (
                    Err(AppError::Fixed(irmind_app::FixedAppError::SourceLimit)),
                    None,
                )
            }
            ("parser-pcap", "pcap-source-v1") => {
                let mut reader = HashingReader::new(&mut *file);
                let measured =
                    decoder
                        .packet_source_budget(&mut reader, cancel)
                        .and_then(|budget| {
                            reader.drain(cancel)?;
                            if reader.bytes != physical {
                                return Err(super::direct::source_changed(path.to_owned())?);
                            }
                            Ok(budget)
                        });
                let measured = if reader.io_failed {
                    Err(storage("source read failed"))
                } else {
                    measured
                };
                (measured.map(Some), Some(reader.finish()))
            }
            _ => (decoder.normalized_source_budget(file, cancel), None),
        };
        let rewind = file.rewind().map_err(storage);
        let declared = source_preflight_result(result, path)?;
        rewind?;
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        let reservation = match declared {
            Some(budget) => SourceReservation {
                preflight_hash,
                ..reserve_profile(id, budget)?
            },
            None => SourceReservation {
                normalized_bytes: standard_allowance(physical)?,
                // An encoding change after reservation cannot expand a plain
                // JSON source past the bytes already admitted for that file.
                decoded_byte_ceiling: matches!(
                    (id.name, id.version),
                    ("parser-json", "json-source-v1")
                )
                .then_some(physical),
                packets: None,
                packet_staging: None,
                ordered_parquet_measured: false,
                storage_measured: false,
                preflight_hash: None,
            },
        };
        Ok((physical, reservation))
    }

    #[cfg(test)]
    pub(super) fn stage_source(
        &self,
        case: &CaseId,
        mut input: Input,
        parser: &dyn StreamingEventParser,
        copied: bool,
        cancel: &CancellationToken,
    ) -> Result<StagedSource, AppError> {
        let (metadata, hash, size) =
            stream::initial_hash(&mut input.file, cancel, self.profile.as_deref())?;
        self.stage_hashed_source(case, input, parser, copied, cancel, (metadata, hash, size))
    }

    pub(super) fn stage_hashed_source(
        &self,
        case: &CaseId,
        mut input: Input,
        parser: &dyn StreamingEventParser,
        copied: bool,
        cancel: &CancellationToken,
        initial: (std::fs::Metadata, [u8; 32], u64),
    ) -> Result<StagedSource, AppError> {
        let (metadata, hash, size) = initial;
        input.check_preflight_hash(&hash)?;
        let _stage = self
            .profile
            .as_ref()
            .map(|p| p.measure(super::super::PartitionPhase::Stage));
        let value = irmind_domain::EvidenceHash::parse(&irmind_app::hex(&hash))
            .map_err(|_| invalid_source())?;
        let sample = source_sample(&mut input.file)?;
        let mut spool = RowSpool::new(self, case, input.budget)?;
        let mut position = None;
        let mut needs_sort = false;
        let (report, mapping) = self.decode_mapped(
            case,
            input.storage_measured,
            &mut stream::VerifiedInput {
                source: &mut input.file,
                sample: &sample,
                relative_path: &input.path,
                hash,
                hash_value: &value,
                size,
                cancel,
                parser,
                decode_budget: input.decode_budget,
            },
            &mut |row| {
                if cancel.is_cancelled() {
                    return Err(AppError::Cancelled);
                }
                let key = row.sort_key();
                if let Some(old) = position {
                    needs_sort |= irmind_domain::compare_record_keys(old, key, false)
                        .map_err(|_| invalid_source())?
                        .is_gt();
                }
                position = Some(key);
                spool.push(&row)
            },
        )?;
        let completed = spool.finish(report.accepted)?;
        verify_source_unchanged(&input.file, &metadata, &value)?;
        Ok(StagedSource {
            mapping,
            spool: completed.file,
            manifest: Self::source_manifest(&input.path, &metadata, size, value, copied)?,
            report,
            sample_hash: irmind_app::sha256(&sample),
            normalized_hash: completed.hash,
            needs_sort,
            disk: completed.disk,
        })
    }
}

pub(super) fn source_sample(file: &mut File) -> Result<Vec<u8>, AppError> {
    file.seek(SeekFrom::Start(0)).map_err(storage)?;
    let mut sample = Vec::new();
    file.take(64 * 1024)
        .read_to_end(&mut sample)
        .map_err(storage)?;
    Ok(sample)
}

pub(super) fn check_space(available: u64, required: u64) -> Result<(), AppError> {
    if available < required {
        return Err(AppError::Fixed(
            irmind_app::FixedAppError::StorageCaseStagingCapacity {
                required,
                available,
            },
        ));
    }
    Ok(())
}
pub(super) fn no_space() -> AppError {
    AppError::Fixed(irmind_app::FixedAppError::StorageNormalizedStagingSpace)
}

pub(super) fn normalized_source_limit(required: u64, allowance: u64) -> AppError {
    AppError::Fixed(irmind_app::FixedAppError::StorageNormalizedSourceLimit {
        required,
        allowance,
    })
}

pub(super) fn standard_allowance(physical: u64) -> Result<u64, AppError> {
    physical
        .checked_mul(EXPANSION_RESERVATION)
        .and_then(|n| n.checked_add(MAX_STAGED_ROW))
        .ok_or_else(no_space)
}
#[cfg(test)]
#[path = "staging/budget_tests.rs"]
mod budget_tests;

impl Input {
    pub(super) fn check_preflight_hash(&self, hash: &[u8; 32]) -> Result<(), AppError> {
        if self
            .preflight_hash
            .is_some_and(|expected| &expected != hash)
        {
            return Err(super::direct::source_changed(self.path.clone())?);
        }
        Ok(())
    }
}

fn reserve_profile(
    id: irmind_app::ParserIdentity<'_>,
    budget: NormalizedSourceBudget,
) -> Result<SourceReservation, AppError> {
    let (decoded_byte_ceiling, packets, packet_staging) = match budget.profile() {
        NormalizedExpansionProfile::CompactFlow32 if id.name == "parser-vpc-flow" => {
            (None, None, None)
        }
        NormalizedExpansionProfile::DecodedJson16
            if matches!(
                (id.name, id.version),
                ("parser-fdr", "fdr-source-v1") | ("parser-json", "json-source-v1")
            ) =>
        {
            (Some(budget.decoded_bytes()), None, None)
        }
        NormalizedExpansionProfile::PcapPackets {
            packets,
            date_partitions,
            needs_sort,
            ..
        } if (id.name, id.version) == ("parser-pcap", "pcap-source-v1") => (
            Some(budget.decoded_bytes()),
            Some(packets),
            Some((date_partitions, needs_sort)),
        ),
        _ => return Err(invalid_source()),
    };
    Ok(SourceReservation {
        normalized_bytes: budget.allowance()?,
        decoded_byte_ceiling,
        packets,
        packet_staging,
        ordered_parquet_measured: false,
        storage_measured: false,
        preflight_hash: None,
    })
}

fn source_preflight_result(
    result: Result<Option<NormalizedSourceBudget>, AppError>,
    path: &str,
) -> Result<Option<NormalizedSourceBudget>, AppError> {
    use irmind_app::{FixedAppError, RejectedSource, SourceFailureReason};
    let mut samples = Vec::new();
    let reason = match result {
        Err(AppError::Fixed(FixedAppError::SourceFormat)) => SourceFailureReason::Format,
        Err(AppError::Fixed(FixedAppError::PcapPacketLimit)) => {
            samples.push("pcap:packet-count".into());
            SourceFailureReason::Limit
        }
        Err(AppError::Fixed(FixedAppError::SourceLimit)) => SourceFailureReason::Limit,
        other => return other,
    };
    Err(AppError::SourceFailure(RejectedSource::try_new(
        path.into(),
        reason,
        samples,
    )?))
}
