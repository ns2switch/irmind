//! Shared extent reservations for private `CloudTrail` staging.
use super::{AppError, invalid_source, storage};
use fs4::fs_std::FileExt;
#[cfg(test)]
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Seek as _, Write},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Instant,
};

const EXTENT: u64 = 8 * 1024 * 1024;
#[cfg(test)]
const MAX_FRAME: usize = irmind_domain::SOURCE_MAX_BYTES;
#[cfg(test)]
const HEADER_BYTES: u64 = 4;

pub(in crate::parquet_store) struct CaptureQuota {
    root: PathBuf,
    cap: u64,
    headroom: u64,
    allocated: Mutex<u64>,
    profile: Option<Arc<crate::parquet_store::ParquetProfile>>,
}

impl CaptureQuota {
    #[cfg(test)]
    pub(in crate::parquet_store) fn new(root: PathBuf, cap: u64, headroom: u64) -> Arc<Self> {
        Self::profiled(root, cap, headroom, None)
    }

    pub(in crate::parquet_store) fn profiled(
        root: PathBuf,
        cap: u64,
        headroom: u64,
        profile: Option<Arc<crate::parquet_store::ParquetProfile>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            root,
            cap,
            headroom,
            allocated: Mutex::new(0),
            profile,
        })
    }

    pub(in crate::parquet_store) fn lease(self: &Arc<Self>) -> ExtentLease {
        ExtentLease {
            pool: Arc::clone(self),
            allocated: 0,
        }
    }

    #[cfg(test)]
    pub(super) fn create(self: &Arc<Self>) -> Result<CaptureSpool, AppError> {
        Ok(CaptureSpool {
            output: self.stage()?,
            size: 0,
            rows: 0,
            hash: Sha256::new(),
            failed: false,
        })
    }

    #[cfg(test)]
    pub(super) fn stage(self: &Arc<Self>) -> Result<ReservedOutput, AppError> {
        Ok(ReservedOutput {
            // Close the anonymous file before crediting its extent reservation.
            file: tempfile::tempfile_in(&self.root).map_err(storage)?,
            path: None,
            quota: self.lease(),
            size: 0,
            failed: false,
        })
    }
    /// A named private capture can be promoted as the copied original.
    pub(in crate::parquet_store) fn stage_capture(
        self: &Arc<Self>,
    ) -> Result<ReservedOutput, AppError> {
        let temp = tempfile::Builder::new()
            .prefix("irmind-object-cloudtrail-")
            .tempfile_in(&self.root)
            .map_err(storage)?;
        irmind_fs::private_file(temp.path()).map_err(storage)?;
        let (file, path) = temp.into_parts();
        Ok(ReservedOutput {
            file,
            path: Some(path),
            quota: self.lease(),
            size: 0,
            failed: false,
        })
    }
}

pub(in crate::parquet_store) struct ExtentLease {
    pool: Arc<CaptureQuota>,
    allocated: u64,
}

impl ExtentLease {
    pub(in crate::parquet_store) fn sibling(&self) -> Self {
        self.pool.lease()
    }

    pub(in crate::parquet_store) fn before_write(
        &mut self,
        file: &File,
        end: u64,
    ) -> Result<(), AppError> {
        if end <= self.allocated {
            return Ok(());
        }
        let waiting = self.pool.profile.as_ref().map(|_| Instant::now());
        let mut used = self.pool.allocated.lock().map_err(storage)?;
        let timing = waiting.map(|start| (start.elapsed(), Instant::now()));
        let disk = fs4::available_space(&self.pool.root).map_err(storage)?;
        let available = disk
            .saturating_sub(self.pool.headroom)
            .min(self.pool.cap.saturating_sub(*used));
        let needed = end - self.allocated;
        if needed > available {
            return Err(capacity(needed, available));
        }
        let target = end
            .checked_next_multiple_of(EXTENT)
            .ok_or_else(invalid_source)?;
        let reserve = (target - self.allocated).min(available);
        if let Err(error) = file.allocate(self.allocated + reserve) {
            return if error.kind() == std::io::ErrorKind::StorageFull {
                let left = fs4::available_space(&self.pool.root).map_err(storage)?;
                Err(capacity(
                    needed,
                    left.saturating_sub(self.pool.headroom)
                        .min(self.pool.cap.saturating_sub(*used)),
                ))
            } else {
                Err(storage(error))
            };
        }
        self.allocated += reserve;
        *used += reserve;
        drop(used);
        if let Some((profile, (wait, started))) = self.pool.profile.as_ref().zip(timing) {
            profile.record_capture_quota(wait, started.elapsed());
        }
        Ok(())
    }

    pub(in crate::parquet_store) fn trim(&mut self, file: &File, size: u64) -> std::io::Result<()> {
        file.set_len(size)?;
        self.resized(size);
        Ok(())
    }

    fn resized(&mut self, size: u64) {
        let mut used = self
            .pool
            .allocated
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *used -= self.allocated - size;
        self.allocated = size;
    }
}

impl Drop for ExtentLease {
    fn drop(&mut self) {
        self.resized(0);
    }
}

#[cfg(test)]
pub(super) struct CaptureSpool {
    output: ReservedOutput,
    size: u64,
    rows: u64,
    hash: Sha256,
    failed: bool,
}

#[cfg(test)]
impl CaptureSpool {
    pub(super) fn append(&mut self, bytes: &[u8]) -> Result<(), AppError> {
        if self.failed {
            return Err(invalid_source());
        }
        self.failed = true;
        if bytes.is_empty() || bytes.len() > MAX_FRAME {
            return Err(invalid_source());
        }
        let header = u32::try_from(bytes.len())
            .map_err(|_| invalid_source())?
            .to_be_bytes();
        let next = self
            .size
            .checked_add(HEADER_BYTES + bytes.len() as u64)
            .ok_or_else(invalid_source)?;
        let rows = self.rows.checked_add(1).ok_or_else(invalid_source)?;
        self.output.append(&[&header, bytes])?;
        self.hash.update(header);
        self.hash.update(bytes);
        self.size = next;
        self.rows = rows;
        self.failed = false;
        Ok(())
    }

    pub(super) fn finish(mut self) -> Result<CompletedCapture, AppError> {
        if self.failed {
            return Err(invalid_source());
        }
        self.output.trim_and_rewind()?;
        Ok(CompletedCapture {
            file: self.output.file,
            size: self.size,
            sha256: self.hash.finalize().into(),
            rows: self.rows,
            _lease: self.output.quota,
        })
    }
}

#[cfg(test)]
pub(super) struct CompletedCapture {
    file: File,
    pub(super) size: u64,
    sha256: [u8; 32],
    rows: u64,
    _lease: ExtentLease,
}

#[cfg(test)]
impl CompletedCapture {
    /// The callback may stage derived records. They can be used only after
    /// this returns successfully and the original passes its own checks.
    pub(super) fn replay(
        mut self,
        mut stage: impl FnMut(&[u8]) -> Result<(), AppError>,
    ) -> Result<u64, AppError> {
        use std::io::Read as _;
        let mut left = self.size;
        let mut frame = Vec::new();
        let mut hash = Sha256::new();
        for _ in 0..self.rows {
            let mut header = [0; 4];
            self.file.read_exact(&mut header).map_err(storage)?;
            let length = u32::from_be_bytes(header) as usize;
            left = left
                .checked_sub(HEADER_BYTES + length as u64)
                .filter(|_| (1..=MAX_FRAME).contains(&length))
                .ok_or_else(invalid_source)?;
            frame.resize(length, 0);
            self.file.read_exact(&mut frame).map_err(storage)?;
            hash.update(header);
            hash.update(&frame);
            stage(&frame)?;
        }
        let mut extra = [0; 1];
        let sha256: [u8; 32] = hash.finalize().into();
        if left != 0 || self.file.read(&mut extra).map_err(storage)? != 0 || sha256 != self.sha256 {
            return Err(invalid_source());
        }
        Ok(self.rows)
    }
}

/// One unpublished output in the shared quota. The same sink can back a
/// capture frame, copied original, merge run or Parquet writer.
pub(in crate::parquet_store) struct ReservedOutput {
    file: File,
    path: Option<tempfile::TempPath>,
    quota: ExtentLease,
    size: u64,
    failed: bool,
}

impl ReservedOutput {
    pub(in crate::parquet_store) fn append(&mut self, buffers: &[&[u8]]) -> Result<(), AppError> {
        if self.failed {
            return Err(invalid_source());
        }
        self.failed = true;
        let next = buffers.iter().try_fold(self.size, |size, buffer| {
            size.checked_add(buffer.len() as u64)
                .ok_or_else(invalid_source)
        })?;
        self.quota.before_write(&self.file, next)?;
        for bytes in buffers {
            self.file.write_all(bytes).map_err(storage)?;
        }
        self.size = next;
        self.failed = false;
        Ok(())
    }

    fn trim_and_rewind(&mut self) -> Result<(), AppError> {
        if self.failed {
            return Err(invalid_source());
        }
        self.quota.trim(&self.file, self.size).map_err(storage)?;
        self.file.rewind().map_err(storage)
    }

    #[cfg(test)]
    pub(in crate::parquet_store) fn read_handle(&mut self) -> Result<&mut File, AppError> {
        self.trim_and_rewind()?;
        Ok(&mut self.file)
    }

    pub(in crate::parquet_store) fn finish_capture(
        mut self,
        copy_original: bool,
    ) -> Result<SourceCapture, AppError> {
        self.trim_and_rewind()?;
        let expected = irmind_fs::SourceFileSnapshot::capture(&self.file).map_err(storage)?;
        Ok(SourceCapture {
            retained_handle: (copy_original || cfg!(windows)).then_some(self.file),
            path: self.path.ok_or_else(invalid_source)?,
            expected,
            quota: self.quota,
        })
    }
}

/// A completed private gzip capture. The reservation and identity outlive
/// its file descriptor. Copy mode retains the writing handle for promotion.
/// Windows retains it because the last-write timestamp can change on close.
pub(in crate::parquet_store) struct SourceCapture {
    retained_handle: Option<File>,
    path: tempfile::TempPath,
    expected: irmind_fs::SourceFileSnapshot,
    quota: ExtentLease,
}

impl SourceCapture {
    pub(in crate::parquet_store) fn reopen(&self) -> Result<File, AppError> {
        let root = self.path.parent().ok_or_else(invalid_source)?;
        let name = self.path.file_name().ok_or_else(invalid_source)?;
        let opened = irmind_fs::open_regular_no_follow(root, name.as_ref()).map_err(storage)?;
        if irmind_fs::SourceFileSnapshot::capture(&opened).map_err(storage)? != self.expected {
            return Err(invalid_source());
        }
        Ok(opened)
    }

    pub(in crate::parquet_store) fn path(&self) -> &std::path::Path {
        &self.path
    }

    pub(in crate::parquet_store) fn pool(&self) -> &Arc<CaptureQuota> {
        &self.quota.pool
    }

    pub(in crate::parquet_store) fn sync(&self) -> Result<(), AppError> {
        self.retained_handle
            .as_ref()
            .ok_or_else(invalid_source)?
            .sync_all()
            .map_err(storage)
    }
}

impl Write for ReservedOutput {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.append(&[bytes]).map_err(std::io::Error::other)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

fn capacity(required: u64, available: u64) -> AppError {
    AppError::Fixed(irmind_app::FixedAppError::StorageCaseStagingCapacity {
        required,
        available,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn completed_capture_rejects_replaced_identity_without_retaining_a_descriptor() {
        let root = tempfile::tempdir().unwrap();
        let quota = CaptureQuota::new(root.path().to_owned(), EXTENT, 0);
        let mut output = quota.stage_capture().unwrap();
        output.append(&[b"same synthetic capture bytes"]).unwrap();
        let capture = output.finish_capture(false).unwrap();
        assert!(capture.retained_handle.is_none());
        let original = capture.reopen().unwrap();
        let modified = original.metadata().unwrap().modified().unwrap();
        std::fs::rename(capture.path(), root.path().join("previous")).unwrap();
        std::fs::write(capture.path(), b"same synthetic capture bytes").unwrap();
        std::fs::File::options()
            .write(true)
            .open(capture.path())
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(modified))
            .unwrap();
        assert!(capture.reopen().is_err());
    }

    #[test]
    fn concurrent_capture_spools_share_the_reserved_capacity() {
        let root = tempfile::tempdir().unwrap();
        let pool = CaptureQuota::new(root.path().to_owned(), EXTENT, 0);
        let mut first = pool.create().unwrap();
        first.append(b"first synthetic frame").unwrap();
        let mut second = pool.create().unwrap();
        assert!(matches!(
            second.append(b"another frame"),
            Err(AppError::Fixed(
                irmind_app::FixedAppError::StorageCaseStagingCapacity {
                    required: 17,
                    available: 0
                }
            ))
        ));
        assert!(second.finish().is_err());
        let first = first.finish().unwrap();
        let mut second = pool.create().unwrap();
        second.append(b"another frame").unwrap();
        let second = second.finish().unwrap();
        assert_eq!(second.size, 17);
        assert_eq!(
            first
                .replay(|bytes| {
                    assert_eq!(bytes, b"first synthetic frame");
                    Ok(())
                })
                .unwrap(),
            1
        );
    }

    #[test]
    fn corruption_in_the_last_frame_never_yields_a_valid_replay() {
        use std::io::SeekFrom;

        let root = tempfile::tempdir().unwrap();
        let pool = CaptureQuota::new(root.path().to_owned(), EXTENT, 0);
        let mut spool = pool.create().unwrap();
        spool.append(b"first").unwrap();
        spool.append(b"last").unwrap();
        let mut stored = spool.finish().unwrap();
        stored.file.seek(SeekFrom::End(-1)).unwrap();
        stored.file.write_all(b"X").unwrap();
        stored.file.rewind().unwrap();
        assert!(stored.replay(|_| Ok(())).is_err());
        assert_eq!(*pool.allocated.lock().unwrap(), 0);
    }

    #[test]
    fn captured_source_merge_run_and_parquet_compete_for_one_quota() {
        use arrow_array::{Int64Array, RecordBatch};
        use parquet::arrow::{ArrowWriter, arrow_reader::ParquetRecordBatchReaderBuilder};

        let root = tempfile::tempdir().unwrap();
        let quota = CaptureQuota::new(root.path().to_owned(), EXTENT, 0);
        let mut capture = quota.create().unwrap();
        capture.append(b"synthetic capture").unwrap();

        let mut blocked = quota.stage().unwrap();
        assert!(blocked.write_all(b"synthetic merge run").is_err());
        assert!(blocked.trim_and_rewind().is_err());
        let capture = capture.finish().unwrap();
        let mut run = quota.stage().unwrap();
        run.write_all(b"synthetic merge run").unwrap();
        run.trim_and_rewind().unwrap();
        let batch = RecordBatch::try_from_iter([(
            "item",
            Arc::new(Int64Array::from(vec![1])) as arrow_array::ArrayRef,
        )])
        .unwrap();
        let output = quota.stage().unwrap();
        let mut writer = ArrowWriter::try_new(output, batch.schema(), None).unwrap();
        writer.write(&batch).unwrap();
        let mut output = writer.into_inner().unwrap();
        output.trim_and_rewind().unwrap();
        assert_eq!(
            *quota.allocated.lock().unwrap(),
            capture.size + run.size + output.size
        );
        let table = ParquetRecordBatchReaderBuilder::try_new(output.file.try_clone().unwrap())
            .unwrap()
            .build()
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(table, batch);
        drop(output);
        drop(run);
        drop(capture);
        assert_eq!(*quota.allocated.lock().unwrap(), 0);
    }
}
