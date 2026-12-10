//! Extent reservations for the provisional CloudTrail capture prototype.
use super::{AppError, invalid_source, storage};
use fs4::fs_std::FileExt;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Seek as _, Write as _},
    path::PathBuf,
    sync::{Arc, Mutex},
};

const EXTENT: u64 = 8 * 1024 * 1024;

pub(super) struct CaptureQuota {
    root: PathBuf,
    cap: u64,
    headroom: u64,
    allocated: Mutex<u64>,
}

impl CaptureQuota {
    pub(super) fn new(root: PathBuf, cap: u64, headroom: u64) -> Arc<Self> {
        Arc::new(Self {
            root,
            cap,
            headroom,
            allocated: Mutex::new(0),
        })
    }

    pub(super) fn create(self: &Arc<Self>) -> Result<CaptureSpool, AppError> {
        Ok(CaptureSpool {
            // Anonymous until the caller has validated the source and projection.
            handle: tempfile::tempfile_in(&self.root).map_err(storage)?,
            quota: ExtentLease {
                pool: Arc::clone(self),
                allocated: 0,
            },
            size: 0,
            hash: Sha256::new(),
            failed: false,
        })
    }
}

struct ExtentLease {
    pool: Arc<CaptureQuota>,
    allocated: u64,
}

impl ExtentLease {
    fn before_write(&mut self, file: &File, end: u64) -> Result<(), AppError> {
        if end <= self.allocated {
            return Ok(());
        }
        let mut used = self.pool.allocated.lock().map_err(storage)?;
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

pub(super) struct CaptureSpool {
    // Dropped before the lease, including on an error path.
    handle: File,
    quota: ExtentLease,
    size: u64,
    hash: Sha256,
    failed: bool,
}

impl CaptureSpool {
    pub(super) fn append(&mut self, bytes: &[u8]) -> Result<(), AppError> {
        if self.failed {
            return Err(invalid_source());
        }
        let next = self
            .size
            .checked_add(bytes.len() as u64)
            .ok_or_else(invalid_source)?;
        self.failed = true;
        self.quota.before_write(&self.handle, next)?;
        self.handle.write_all(bytes).map_err(storage)?;
        self.hash.update(bytes);
        self.size = next;
        self.failed = false;
        Ok(())
    }

    pub(super) fn finish(mut self) -> Result<CompletedCapture, AppError> {
        if self.failed {
            return Err(invalid_source());
        }
        self.handle.set_len(self.size).map_err(storage)?;
        self.quota.resized(self.size);
        self.handle.rewind().map_err(storage)?;
        Ok(CompletedCapture {
            file: self.handle,
            size: self.size,
            sha256: self.hash.finalize().into(),
            _lease: self.quota,
        })
    }
}

pub(super) struct CompletedCapture {
    pub(super) file: File,
    pub(super) size: u64,
    pub(super) sha256: [u8; 32],
    _lease: ExtentLease,
}

fn capacity(required: u64, available: u64) -> AppError {
    AppError::Fixed(irmind_app::FixedAppError::StorageCaseStagingCapacity {
        required,
        available,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read as _;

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
                    required: 13,
                    available: 0
                }
            ))
        ));
        assert!(second.finish().is_err());
        let mut first = first.finish().unwrap();
        let mut second = pool.create().unwrap();
        second.append(b"another frame").unwrap();
        let second = second.finish().unwrap();
        assert_eq!(second.size, 13);
        assert_eq!(second.sha256, irmind_app::sha256(b"another frame"));
        let mut bytes = Vec::new();
        first.file.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"first synthetic frame");
    }
}
