use super::super::local::{stream, verify_source_unchanged};
use super::super::{
    AppError, CancellationToken, CaseId, File, ParquetStore, ParseReport, Path, RecordRow,
    SourceManifestV1, StreamingEventParser, invalid_source, storage,
};
use super::temporary::DiskLease;
use irmind_app::source_mapping::{
    DecodeBudget, NormalizedExpansionProfile, NormalizedSourceBudget,
};
use std::{
    io::{Read, Seek, SeekFrom},
    sync::Arc,
};
mod row_spool;
use super::super::mapped::ExtentLease;
pub(super) use row_spool::RowSpool;

const EXPANSION_RESERVATION: u64 = 16;
const MARGIN: u64 = 64 * 1024 * 1024;
const SOURCE_SAMPLE_BYTES: usize = 64 * 1024;
pub(super) const MAX_STAGED_ROW: u64 = 64 * 1024 * 1024;

struct AdmittedSource {
    hash: [u8; 32],
    sample: Arc<[u8]>,
    snapshot: irmind_fs::SourceFileSnapshot,
    capture: Option<super::super::mapped::ReservedOutput>,
}

#[derive(Clone)]
pub(super) struct SourceReservation {
    pub(super) normalized_bytes: u64,
    pub(super) decoded_byte_ceiling: Option<u64>,
    admitted: Option<Arc<AdmittedSource>>,
}

impl SourceReservation {
    pub(super) fn snapshot(&self) -> Option<&irmind_fs::SourceFileSnapshot> {
        self.admitted.as_ref().map(|source| &source.snapshot)
    }
    pub(super) fn captured(&self) -> Option<&super::super::mapped::ReservedOutput> {
        self.admitted.as_ref()?.capture.as_ref()
    }
}

pub(super) struct Input {
    pub file: File,
    original: Option<File>,
    pub path: String,
    pub budget: u64,
    pub(super) decode_budget: irmind_app::source_mapping::DecodeBudget,
    admitted: Option<Arc<AdmittedSource>>,
}

impl Input {
    pub(super) fn has_private_capture(&self) -> bool {
        self.original.is_some()
    }

    pub(super) fn reserve_staging(&self) -> Option<ExtentLease> {
        Some(self.admitted.as_ref()?.capture.as_ref()?.pool().lease())
    }

    pub(super) fn initial_hash(
        &mut self,
        cancel: &CancellationToken,
        profile: Option<&super::super::ParquetProfile>,
    ) -> Result<(std::fs::Metadata, [u8; 32], u64), AppError> {
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        if let Some(admitted) = &self.admitted {
            if admitted.snapshot
                != irmind_fs::SourceFileSnapshot::capture(
                    self.original.as_ref().unwrap_or(&self.file),
                )
                .map_err(storage)?
            {
                return Err(changed_source(&self.path)?);
            }
            let metadata = self
                .original
                .as_ref()
                .unwrap_or(&self.file)
                .metadata()
                .map_err(storage)?;
            let size = metadata.len();
            return Ok((metadata, admitted.hash, size));
        }
        stream::initial_hash(&mut self.file, cancel, profile)
    }

    pub(super) fn verify_after_decode(
        &self,
        metadata: &std::fs::Metadata,
        hash: &irmind_domain::EvidenceHash,
    ) -> Result<(), AppError> {
        if let Some(admitted) = &self.admitted {
            let after = irmind_fs::SourceFileSnapshot::capture(
                self.original.as_ref().unwrap_or(&self.file),
            )
            .map_err(storage)?;
            if after != admitted.snapshot {
                return Err(changed_source(&self.path)?);
            }
            return Ok(());
        }
        verify_source_unchanged(&self.file, metadata, hash)
    }

    pub(super) fn source_sample(&mut self) -> Result<Arc<[u8]>, AppError> {
        if let Some(admitted) = &self.admitted {
            return Ok(admitted.sample.clone());
        }
        source_sample(&mut self.file).map(Arc::from)
    }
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
    pub reservation: Option<ExtentLease>,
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
                Some(budgets) => budgets.get(path).ok_or_else(invalid_source)?.clone(),
                None => SourceReservation {
                    normalized_bytes: standard_allowance(physical)?,
                    decoded_byte_ceiling: None,
                    admitted: None,
                },
            };
            if reservation.captured().is_none() {
                required = required
                    .checked_add(reservation.normalized_bytes)
                    .ok_or_else(no_space)?;
            }
            let (file, original) = if let Some(capture) = reservation.captured() {
                (
                    capture
                        .reopen()
                        .map_err(|error| changed_source(path).unwrap_or(error))?,
                    Some(file),
                )
            } else {
                (file, None)
            };
            inputs.push(Input {
                file,
                original,
                path: path.clone(),
                budget: reservation.normalized_bytes,
                decode_budget: DecodeBudget::sequential()
                    .with_decoded_byte_ceiling(reservation.decoded_byte_ceiling),
                admitted: reservation.admitted,
            });
        }
        let dir = self.spool_dir(case)?;
        check_space(fs4::available_space(&dir).map_err(storage)?, required)?;
        Ok(inputs)
    }
    #[cfg(test)]
    pub(super) fn normalized_allowance(
        &self,
        file: &mut File,
        parser: &dyn StreamingEventParser,
        path: &str,
        cancel: &CancellationToken,
    ) -> Result<(u64, SourceReservation), AppError> {
        self.normalized_allowance_with_capture(file, parser, path, None, cancel)
    }

    pub(super) fn normalized_allowance_with_capture(
        &self,
        file: &mut File,
        parser: &dyn StreamingEventParser,
        path: &str,
        quota: Option<&Arc<super::super::mapped::CaptureQuota>>,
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
        if matches!((id.name, id.version), ("parser-json", "json-source-v1"))
            && let Some(quota) = quota
            && decoder.supports_capture_decode()
            && let Some(source) = {
                let _capture = self
                    .profile
                    .as_ref()
                    .map(|p| p.measure(super::super::PartitionPhase::Capture));
                compressed_capture(file, path, physical, quota, cancel)?
            }
        {
            return Ok((
                physical,
                SourceReservation {
                    admitted: Some(Arc::new(source)),
                    // All staged writers consume the shared physical quota.
                    // Enforce the exact expansion allowance before publication.
                    normalized_bytes: standard_allowance(
                        NormalizedSourceBudget::MAX_DECODED_BYTES,
                    )?,
                    decoded_byte_ceiling: Some(NormalizedSourceBudget::MAX_DECODED_BYTES),
                },
            ));
        }
        file.rewind().map_err(storage)?;
        let json = matches!((id.name, id.version), ("parser-json", "json-source-v1"));
        let result = if json {
            measure_json_size(file, decoder, path, physical, cancel)
        } else {
            decoder
                .normalized_source_budget(file, cancel)
                .map(|budget| (budget, None))
        };
        let rewind = file.rewind().map_err(storage);
        let (declared, admitted) = source_preflight_result(result, path)?;
        rewind?;
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        let reservation = match declared {
            Some(budget) => SourceReservation {
                admitted,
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
                admitted: None,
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
        let _stage = self
            .profile
            .as_ref()
            .map(|p| p.measure(super::super::PartitionPhase::Stage));
        let value = irmind_domain::EvidenceHash::parse(&irmind_app::hex(&hash))
            .map_err(|_| invalid_source())?;
        let sample = input.source_sample()?;
        let mut spool = RowSpool::new(self, case, input.budget, input.reserve_staging())?;
        let mut position = None;
        let mut needs_sort = false;
        let tuple_reservation = input.reserve_staging();
        let mut verified = stream::VerifiedInput {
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
            parser,
            decode_budget: input.decode_budget,
        };
        let (report, mapping) = self.decode_mapped(case, &mut verified, &mut |row| {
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
        })?;
        if let Some(expansion) = verified.capture_expansion {
            let allowance = expansion.allowance()?;
            if spool.written_bytes() > allowance {
                return Err(normalized_source_limit(spool.written_bytes(), allowance));
            }
        }
        let completed = spool.finish(report.accepted)?;
        input.verify_after_decode(&metadata, &value)?;
        Ok(StagedSource {
            mapping,
            spool: completed.file,
            manifest: Self::source_manifest(&input.path, &metadata, size, value, copied)?,
            report,
            sample_hash: irmind_app::sha256(&sample),
            normalized_hash: completed.hash,
            needs_sort,
            disk: completed.disk,
            reservation: completed.reservation,
        })
    }
}

fn measure_json_size(
    file: &mut File,
    decoder: &dyn irmind_app::SourceDecoder,
    path: &str,
    physical: u64,
    cancel: &CancellationToken,
) -> Result<(Option<NormalizedSourceBudget>, Option<Arc<AdmittedSource>>), AppError> {
    let mut admitted = None;
    let before = irmind_fs::SourceFileSnapshot::capture(file);
    let mut reader = super::super::HashingReader::new(&mut *file);
    let mut sample = Vec::new();
    let mut sampled = SampleReader {
        inner: &mut reader,
        sample: &mut sample,
    };
    let result = decoder.normalized_source_budget_from_reader(&mut sampled, physical, cancel);
    let complete = !reader.io_failed && reader.bytes == physical;
    let hash = reader.finish();
    let snapshot = match before {
        Ok(before) if sample.starts_with(&[0x1f, 0x8b]) && !cancel.is_cancelled() => {
            if before != irmind_fs::SourceFileSnapshot::capture(file).map_err(storage)? {
                return Err(changed_source(path)?);
            }
            Some(before)
        }
        _ => None,
    };
    let budget = match result {
        Ok(Some(_)) if !complete => Err(AppError::Fixed(irmind_app::FixedAppError::SourceFormat)),
        Ok(Some(budget)) => {
            // This prefix belongs to the same compressed bytes as the
            // admitted hash. Decode and publication still recheck it.
            admitted = snapshot.map(|snapshot| {
                Arc::new(AdmittedSource {
                    hash,
                    sample: Arc::from(sample),
                    snapshot,
                    capture: None,
                })
            });
            Ok(Some(budget))
        }
        Ok(None) => {
            file.rewind().map_err(storage)?;
            decoder.normalized_source_budget(file, cancel)
        }
        Err(error) => Err(error),
    };
    Ok((budget?, admitted))
}

/// Capture the original once before inflating or interpreting any of its bytes.
fn compressed_capture(
    file: &mut File,
    path: &str,
    physical: u64,
    quota: &Arc<super::super::mapped::CaptureQuota>,
    cancel: &CancellationToken,
) -> Result<Option<AdmittedSource>, AppError> {
    use sha2::{Digest, Sha256};

    let before = irmind_fs::SourceFileSnapshot::capture(file).map_err(storage)?;
    let mut prefix = [0; 2];
    match file.read_exact(&mut prefix) {
        Ok(()) if prefix == [0x1f, 0x8b] => {}
        Ok(()) => return Ok(None),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(storage(error)),
    }
    if physical > NormalizedSourceBudget::MAX_DECODED_BYTES {
        return source_preflight_result(
            Err(AppError::Fixed(irmind_app::FixedAppError::SourceLimit)),
            path,
        );
    }
    let mut sample = prefix.to_vec();
    let mut capture = quota.stage_capture()?;
    capture.append(&[&prefix])?;
    let mut sha = Sha256::new();
    sha.update(prefix);
    let mut size = 2u64;
    let mut buffer = vec![0u8; 128 * 1024];
    loop {
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        let read = file.read(&mut buffer).map_err(storage)?;
        if read == 0 {
            break;
        }
        size += read as u64;
        if size > physical {
            return Err(changed_source(path)?);
        }
        let bytes = &buffer[..read];
        let keep = read.min(SOURCE_SAMPLE_BYTES - sample.len());
        sample.extend_from_slice(&bytes[..keep]);
        sha.update(bytes);
        capture.append(&[bytes])?;
    }
    if size != physical
        || before != irmind_fs::SourceFileSnapshot::capture(file).map_err(storage)?
    {
        return Err(changed_source(path)?);
    }
    // Hide the unused backing extent from the gzip decoder and from promotion.
    capture.read_handle()?;
    let hash: [u8; 32] = sha.finalize().into();
    Ok(Some(AdmittedSource {
        hash,
        sample: Arc::from(sample),
        snapshot: before,
        capture: Some(capture),
    }))
}

struct SampleReader<'a, R> {
    inner: R,
    sample: &'a mut Vec<u8>,
}

impl<R: Read> Read for SampleReader<'_, R> {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        let count = self.inner.read(output)?;
        let keep = count.min(SOURCE_SAMPLE_BYTES - self.sample.len());
        self.sample.extend_from_slice(&output[..keep]);
        Ok(count)
    }
}

fn source_sample(file: &mut File) -> Result<Vec<u8>, AppError> {
    file.seek(SeekFrom::Start(0)).map_err(storage)?;
    let mut sample = Vec::new();
    file.take(SOURCE_SAMPLE_BYTES as u64)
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

fn reserve_profile(
    id: irmind_app::ParserIdentity<'_>,
    budget: NormalizedSourceBudget,
) -> Result<SourceReservation, AppError> {
    let decoded_byte_ceiling = match budget.profile() {
        NormalizedExpansionProfile::CompactFlow32 if id.name == "parser-vpc-flow" => None,
        NormalizedExpansionProfile::DecodedJson16
            if matches!(
                (id.name, id.version),
                ("parser-fdr", "fdr-source-v1") | ("parser-json", "json-source-v1")
            ) =>
        {
            Some(budget.decoded_bytes())
        }
        _ => return Err(invalid_source()),
    };
    Ok(SourceReservation {
        normalized_bytes: budget.allowance()?,
        decoded_byte_ceiling,
        admitted: None,
    })
}

pub(super) fn changed_source(path: &str) -> Result<AppError, AppError> {
    Ok(AppError::SourceFailure(
        irmind_app::RejectedSource::try_new(
            path.into(),
            irmind_app::SourceFailureReason::Hash,
            vec![],
        )?,
    ))
}

fn source_preflight_result<T>(result: Result<T, AppError>, path: &str) -> Result<T, AppError> {
    use irmind_app::{FixedAppError, RejectedSource, SourceFailureReason};
    let reason = match result {
        Err(AppError::Fixed(FixedAppError::SourceFormat)) => SourceFailureReason::Format,
        Err(AppError::Fixed(FixedAppError::SourceLimit)) => SourceFailureReason::Limit,
        other => return other,
    };
    Err(AppError::SourceFailure(RejectedSource::try_new(
        path.into(),
        reason,
        vec![],
    )?))
}
