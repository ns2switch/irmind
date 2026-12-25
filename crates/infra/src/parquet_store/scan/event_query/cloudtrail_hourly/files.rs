use super::{AppError, Descriptor, LocalStore, storage};
use irmind_app::{CaseId, Repository as _, VerifiedIndexedCase};
use irmind_domain::EvidenceHash;
use sha2::{Digest as _, Sha256};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

const DIRECTORY: &str = "cloudtrail-combinations-v2";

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
        self.stage_cloudtrail_aggregate(case, |file| {
            self.recompute_verified_cloudtrail_aggregate(case, request, file)
        })
    }

    pub(super) fn stage_cloudtrail_aggregate(
        &self,
        case: &VerifiedIndexedCase<'_>,
        build: impl FnOnce(&mut std::fs::File) -> Result<Descriptor, AppError>,
    ) -> Result<PreparedCloudTrailAggregate, AppError> {
        let first = case.entries().first().ok_or(AppError::InvalidChain(0))?;
        if !irmind_app::case_format::permits_cloudtrail_aggregate(
            irmind_app::case_format::case_root_version(first)?,
        ) {
            return Err(AppError::Policy(
                "CloudTrail aggregate persistence requires a case format that supports aggregates"
                    .into(),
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
        let descriptor = build(file.as_file_mut())?;
        file.as_file().sync_all().map_err(storage)?;
        Ok(PreparedCloudTrailAggregate {
            root,
            file,
            descriptor,
        })
    }

    pub(crate) fn read_registered_cloudtrail_aggregate(
        &self,
        case: &VerifiedIndexedCase<'_>,
        mut descriptor: Descriptor,
        query: irmind_app::cloudtrail_aggregate::CombinationQuery<'_>,
        cancel: &irmind_app::CancellationToken,
    ) -> Result<irmind_app::cloudtrail_aggregate::HourlyAggregate, AppError> {
        use irmind_app::{AdapterPolicyError, FixedAppError};
        use std::time::Instant;
        let mut started = Instant::now();
        let root = self.cloudtrail_aggregate_directory(case.id())?;
        let name = file_name(&descriptor)?;
        self.bind_cloudtrail_query_inventory(case, &mut descriptor)?;
        query_phase("inventory", started);
        started = Instant::now();
        let deadline = started + super::super::MAX_TIME;
        let check = || {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            if Instant::now() >= deadline {
                return Err(FixedAppError::AdapterPolicy(
                    AdapterPolicyError::CloudTrailAggregateDeadline,
                )
                .into());
            }
            Ok(())
        };
        let file = authenticated_file(&root, Path::new(&name), &descriptor, check);
        query_phase("file_hash", started);
        let file = file?;
        let mut view = irmind_app::cloudtrail_aggregate::HourlyAggregate::empty_combination_view(
            descriptor.clone(),
            query.operation,
        )
        .map_err(storage)?;
        let mut available = super::super::MAX_DECODED_BYTES;
        let mut grouping = std::time::Duration::ZERO;
        let started = Instant::now();
        let read = super::combinations::visit_file(
            file,
            query,
            |row| {
                let started = Instant::now();
                let result =
                    view.include_combination(row, query.interval, query.operation, &mut available);
                grouping += started.elapsed();
                result.map_err(|error| {
                    use irmind_app::cloudtrail_aggregate::AggregateError;
                    match error {
                        AggregateError::Limit => FixedAppError::AdapterPolicy(
                            AdapterPolicyError::CloudTrailAggregateMemory,
                        )
                        .into(),
                        AggregateError::Input => FixedAppError::AdapterPolicy(
                            AdapterPolicyError::CloudTrailAggregateArguments,
                        )
                        .into(),
                        other => storage(other),
                    }
                })
            },
            check,
        );
        irmind_app::cloudtrail_aggregate::record_query_phase(
            "read",
            started.elapsed().saturating_sub(grouping),
        );
        irmind_app::cloudtrail_aggregate::record_query_phase("grouping", grouping);
        read?;
        check()?;
        Ok(view)
    }

    pub(crate) fn bind_cloudtrail_query_inventory(
        &self,
        case: &VerifiedIndexedCase<'_>,
        descriptor: &mut Descriptor,
    ) -> Result<(), AppError> {
        let checkpoint = case
            .entries()
            .iter()
            .rev()
            .find(|entry| super::is_evidence_checkpoint(entry.kind))
            .ok_or_else(super::invalid_source)?;
        let head = irmind_app::hex(&checkpoint.hash);
        if head != descriptor.evidence_head {
            return Err(super::invalid_source());
        }
        let mut inventory = self.cloudtrail_inventory.lock().map_err(storage)?;
        if let Some(cached) = inventory.as_ref()
            && &cached.case == case.id()
            && cached.head == head
        {
            return descriptor
                .bind_combination(&head, cached.files.clone(), cached.originals.clone())
                .map_err(storage);
        }
        *inventory = None;
        self.bind_verified_cloudtrail_prefix(case, checkpoint, descriptor)?;
        *inventory = Some(crate::graph_port::CloudTrailInventory {
            case: case.id().clone(),
            head,
            files: descriptor.parquet_sha256.clone(),
            originals: descriptor.coverage.sources.keys().cloned().collect(),
        });
        Ok(())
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

    pub(super) fn check_cloudtrail_aggregate_file_cancelled(
        &self,
        case: &CaseId,
        descriptor: &Descriptor,
        cancel: &irmind_app::CancellationToken,
    ) -> Result<(), AppError> {
        let root = self.cloudtrail_aggregate_directory(case)?;
        let name = file_name(descriptor)?;
        authenticated_file(&root, Path::new(&name), descriptor, || {
            if cancel.is_cancelled() {
                Err(AppError::Cancelled)
            } else {
                Ok(())
            }
        })
        .map(drop)
    }

    pub(super) fn cloudtrail_aggregate_directory(
        &self,
        case: &CaseId,
    ) -> Result<PathBuf, AppError> {
        let case_root = self.parquet.owned_case_path(case);
        let metadata = std::fs::symlink_metadata(&case_root).map_err(storage)?;
        if !metadata.is_dir() || irmind_fs::is_source_link(&metadata) {
            return Err(crate::parquet_store::invalid_source());
        }
        Ok(case_root.join(DIRECTORY))
    }
}

pub(super) fn file_name(descriptor: &Descriptor) -> Result<String, AppError> {
    let digest = EvidenceHash::parse(&descriptor.content_sha256)
        .map_err(|_| crate::parquet_store::invalid_source())?;
    Ok(format!("{}.parquet", digest.as_str()))
}

fn authenticate(root: &Path, path: &Path, descriptor: &Descriptor) -> Result<(), AppError> {
    authenticated_file(root, path, descriptor, || Ok(())).map(drop)
}

fn query_phase(phase: &'static str, started: std::time::Instant) {
    irmind_app::cloudtrail_aggregate::record_query_phase(phase, started.elapsed());
}

pub(super) fn authenticated_file(
    root: &Path,
    path: &Path,
    descriptor: &Descriptor,
    check: impl Fn() -> Result<(), AppError>,
) -> Result<std::fs::File, AppError> {
    let mut file = irmind_fs::open_regular_no_follow(root, path).map_err(storage)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; 64 * 1024];
    loop {
        check()?;
        let count = file.read(&mut buffer).map_err(storage)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    if irmind_app::hex(&hasher.finalize()) != descriptor.content_sha256 {
        return Err(AppError::EvidenceMismatch(
            descriptor.content_sha256.clone(),
        ));
    }
    file.seek(SeekFrom::Start(0)).map_err(storage)?;
    Ok(file)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use irmind_app::cloudtrail_aggregate::{
        CombinationDescriptor, Coverage, Interval, ObservedRecords, SourceCoverage,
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
        let content = b"synthetic immutable content";
        let descriptor = Descriptor::from_combination(
            CombinationDescriptor::from_inputs(
                "a".repeat(64),
                &BTreeSet::from(["b".repeat(64)]),
                &Coverage {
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
                ObservedRecords::default(),
                irmind_app::hex(&Sha256::digest(content)),
            )
            .unwrap(),
        );
        let prepare = || {
            let mut file = tempfile::NamedTempFile::new_in(scratch.path()).unwrap();
            file.write_all(content).unwrap();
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod legacy_phase_probe {
    use super::*;
    use irmind_app::{AuditLog, CancellationToken};
    use std::time::{Duration, Instant};

    #[test]
    #[ignore = "manual timing on an existing legacy aggregate test home"]
    fn cloudtrail_legacy_query_phase_probe() {
        let home = PathBuf::from(std::env::var_os("IRMIND_TEST_LEGACY_AGGREGATE_HOME").unwrap());
        let id =
            CaseId::parse(&std::env::var("IRMIND_TEST_LEGACY_AGGREGATE_CASE").unwrap()).unwrap();
        let store = LocalStore::open(&home).unwrap();
        let started = Instant::now();
        let entries = store.entries(&id).unwrap();
        irmind_app::check_case_prefix_entries(
            &entries,
            store.custody_worker_limit(),
            &CancellationToken::new(),
            |index, previous, entry| {
                assert_eq!(entry.seq, index as u64 + 1);
                assert_eq!(entry.prev, previous);
                assert_eq!(entry.case_id, id.as_str());
                assert_eq!(irmind_app::sha256(&entry.canonical()), entry.hash);
                crate::signing::verify_signature(&entry.public_key, &entry.hash, &entry.sig)
            },
        )
        .unwrap();
        println!("audit_prefix_ms={}", started.elapsed().as_millis());

        let entry = entries
            .iter()
            .rfind(|entry| entry.kind == irmind_domain::AuditEventKind::CloudTrailAggregateV1)
            .unwrap();
        let receipt: irmind_app::cloudtrail_aggregate::CombinationDescriptor =
            serde_json::from_str(&entry.payload).unwrap();
        let root = store
            .parquet
            .owned_case_path(&id)
            .join("cloudtrail-combinations-v1");
        let checkpoint = entries
            .iter()
            .find(|entry| irmind_app::hex(&entry.hash) == receipt.evidence_head)
            .unwrap();
        for _ in 0..2 {
            let started = Instant::now();
            let catalog = store
                .query_catalog_at(&id, checkpoint.seq, &checkpoint.hash)
                .unwrap();
            let original_deadline = started + Duration::from_secs(2);
            println!(
                "inventory_ms={} inventory_artifacts={}",
                started.elapsed().as_millis(),
                catalog.artifacts.len()
            );
            let descriptor = Descriptor::from_combination(receipt.clone());
            let path = file_name(&descriptor).unwrap();
            println!(
                "legacy_deadline_expired_before_hash={}",
                Instant::now() >= original_deadline
            );
            let started = Instant::now();
            authenticate(&root, Path::new(&path), &descriptor).unwrap();
            println!("hash_ms={}", started.elapsed().as_millis());
        }
    }
}
