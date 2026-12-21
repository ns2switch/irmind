use super::{AppError, Descriptor, LocalStore, storage};
use irmind_app::{CaseId, Repository as _, VerifiedIndexedCase};
use irmind_domain::EvidenceHash;
use sha2::{Digest as _, Sha256};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

const DIRECTORY: &str = "cloudtrail-hourly-v1";
const MAX_CONTENT_BYTES: usize = 16 * 1024 * 1024;

/// Case-private staging under the case write lock. The descriptor must be
/// signed before the resulting content is admitted as evidence.
pub struct PreparedCloudTrailAggregate {
    root: PathBuf,
    file: tempfile::NamedTempFile,
    descriptor: Descriptor,
}

impl PreparedCloudTrailAggregate {
    pub fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }

    /// The caller records admission only after this succeeds. Existing
    /// content is verified in place and never replaced.
    pub fn publish(self) -> Result<Descriptor, AppError> {
        let filename = file_name(&self.descriptor)?;
        match self.file.persist_noclobber(self.root.join(&filename)) {
            Ok(file) => {
                file.sync_all().map_err(storage)?;
                irmind_fs::sync_directory(&self.root).map_err(storage)?;
            }
            Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(storage(error.error)),
        }
        authenticate(&self.root, Path::new(&filename), &self.descriptor)?;
        Ok(self.descriptor)
    }
}

impl LocalStore {
    /// Stage a new case aggregate. Format 8 cases can recompute into a
    /// caller-owned temporary sink without publishing a sidecar.
    pub fn prepare_cloudtrail_aggregate_v9(
        &self,
        case: &VerifiedIndexedCase<'_>,
        request: super::CloudTrailAggregateRequest<'_>,
    ) -> Result<PreparedCloudTrailAggregate, AppError> {
        let first = case.entries().first().ok_or(AppError::InvalidChain(0))?;
        if irmind_app::case_format::case_root_version(first)?
            != irmind_app::case_format::CLOUDTRAIL_AGGREGATE_CASE_VERSION
        {
            return Err(AppError::Policy(
                "CloudTrail aggregate persistence requires case format 9".into(),
            ));
        }
        if self.get_case(case.id())?.sealed {
            return Err(AppError::Sealed);
        }
        let case_root = self.parquet.case_dir(case.id())?;
        let root = case_root.join(DIRECTORY);
        match std::fs::create_dir(&root) {
            Ok(()) => irmind_fs::sync_directory(&case_root).map_err(storage)?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(storage(error)),
        }
        irmind_fs::private_dir(&root).map_err(storage)?;
        let mut file = tempfile::Builder::new()
            .prefix(".aggregate-")
            .tempfile_in(&root)
            .map_err(storage)?;
        irmind_fs::private_file(file.path()).map_err(storage)?;
        let descriptor =
            self.recompute_verified_cloudtrail_aggregate(case, request, file.as_file_mut())?;
        if file.as_file().metadata().map_err(storage)?.len() > MAX_CONTENT_BYTES as u64 {
            return Err(storage(
                irmind_app::cloudtrail_aggregate::AggregateError::Limit,
            ));
        }
        file.as_file().sync_all().map_err(storage)?;
        Ok(PreparedCloudTrailAggregate {
            root,
            file,
            descriptor,
        })
    }

    pub(crate) fn read_registered_cloudtrail_aggregate(
        &self,
        case: &CaseId,
        descriptor: Descriptor,
    ) -> Result<irmind_app::cloudtrail_aggregate::HourlyAggregate, AppError> {
        let root = self.cloudtrail_aggregate_directory(case)?;
        let name = file_name(&descriptor)?;
        let mut file =
            irmind_fs::open_regular_no_follow(&root, Path::new(&name)).map_err(storage)?;
        let mut content = Vec::new();
        (&mut file)
            .take((MAX_CONTENT_BYTES + 1) as u64)
            .read_to_end(&mut content)
            .map_err(storage)?;
        let head = descriptor.evidence_head.clone();
        let inputs = descriptor.parquet_sha256.clone();
        irmind_app::cloudtrail_aggregate::HourlyAggregate::reopen(
            descriptor,
            &head,
            &inputs,
            &content,
            MAX_CONTENT_BYTES,
            super::MAX_GROUPS,
        )
        .map_err(storage)
    }

    /// Check the private file without decoding or recalculating it. The
    /// caller checks the descriptor's signature and evidence binding.
    pub fn check_cloudtrail_aggregate_file(
        &self,
        case: &CaseId,
        descriptor: &Descriptor,
    ) -> Result<(), AppError> {
        let root = self.cloudtrail_aggregate_directory(case)?;
        let name = file_name(descriptor)?;
        authenticate(&root, Path::new(&name), descriptor)
    }

    fn cloudtrail_aggregate_directory(&self, case: &CaseId) -> Result<PathBuf, AppError> {
        let case_root = self.parquet.owned_case_path(case);
        let metadata = std::fs::symlink_metadata(&case_root).map_err(storage)?;
        if !metadata.is_dir() || irmind_fs::is_source_link(&metadata) {
            return Err(crate::parquet_store::invalid_source());
        }
        Ok(case_root.join(DIRECTORY))
    }
}

fn file_name(descriptor: &Descriptor) -> Result<String, AppError> {
    let digest = EvidenceHash::parse(&descriptor.content_sha256)
        .map_err(|_| crate::parquet_store::invalid_source())?;
    Ok(format!("{}.json", digest.as_str()))
}

fn authenticate(root: &Path, path: &Path, descriptor: &Descriptor) -> Result<(), AppError> {
    let mut file = irmind_fs::open_regular_no_follow(root, path).map_err(storage)?;
    let mut file = (&mut file).take((MAX_CONTENT_BYTES + 1) as u64);
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let count = file.read(&mut buffer).map_err(storage)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    if file.limit() == 0 || irmind_app::hex(&hasher.finalize()) != descriptor.content_sha256 {
        return Err(AppError::EvidenceMismatch(
            descriptor.content_sha256.clone(),
        ));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use irmind_app::cloudtrail_aggregate::{
        Coverage, Dimension, HourlyAggregate, Interval, SourceCoverage,
    };
    use std::{
        collections::{BTreeMap, BTreeSet},
        io::Write as _,
    };

    #[test]
    fn published_file_is_checked_and_a_mismatch_is_never_overwritten() {
        let scratch = tempfile::tempdir().unwrap();
        let interval = Interval {
            start: 0,
            end: 3_600,
        };
        let aggregate = HourlyAggregate::new(
            "a".repeat(64),
            BTreeSet::from(["b".repeat(64)]),
            BTreeSet::from([Dimension::EventName]),
            Coverage {
                unavailable_files: 0,
                requested: interval,
                sources: BTreeMap::from([(
                    "c".repeat(64),
                    SourceCoverage {
                        windows: vec![interval],
                        rejected_records: 0,
                        known_limitations: BTreeSet::new(),
                    },
                )]),
            },
            16,
        )
        .unwrap();
        let (descriptor, content) = aggregate.finish().unwrap();
        let prepare = || {
            let mut file = tempfile::NamedTempFile::new_in(scratch.path()).unwrap();
            file.write_all(&content).unwrap();
            PreparedCloudTrailAggregate {
                root: scratch.path().to_path_buf(),
                file,
                descriptor: descriptor.clone(),
            }
        };
        let filename = file_name(&descriptor).unwrap();
        assert_eq!(prepare().publish().unwrap(), descriptor);
        assert!(authenticate(scratch.path(), Path::new(&filename), &descriptor).is_ok());
        assert_eq!(prepare().publish().unwrap(), descriptor);
        let destination = scratch.path().join(filename);
        std::fs::write(&destination, b"synthetic corruption").unwrap();
        assert!(matches!(
            prepare().publish(),
            Err(AppError::EvidenceMismatch(_))
        ));
        assert_eq!(std::fs::read(destination).unwrap(), b"synthetic corruption");
    }
}
