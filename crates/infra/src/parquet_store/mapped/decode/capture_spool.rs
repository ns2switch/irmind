//! Extent reservations for the provisional CloudTrail capture prototype.
use super::{AppError, invalid_source, storage};
use fs4::fs_std::FileExt;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read as _, Seek as _, Write as _},
    path::PathBuf,
    sync::{Arc, Mutex},
};

const EXTENT: u64 = 8 * 1024 * 1024;
const MAX_FRAME: usize = irmind_domain::SOURCE_MAX_BYTES;
const HEADER_BYTES: u64 = 4;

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
            rows: 0,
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
    rows: u64,
    hash: Sha256,
    failed: bool,
}

impl CaptureSpool {
    pub(super) fn append(&mut self, bytes: &[u8]) -> Result<(), AppError> {
        if self.failed {
            return Err(invalid_source());
        }
        self.failed = true;
        if bytes.is_empty() || bytes.len() > MAX_FRAME {
            return Err(invalid_source());
        }
        let header = (bytes.len() as u32).to_be_bytes();
        let next = self
            .size
            .checked_add(HEADER_BYTES + bytes.len() as u64)
            .ok_or_else(invalid_source)?;
        let rows = self.rows.checked_add(1).ok_or_else(invalid_source)?;
        self.quota.before_write(&self.handle, next)?;
        self.handle.write_all(&header).map_err(storage)?;
        self.handle.write_all(bytes).map_err(storage)?;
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
        self.handle.set_len(self.size).map_err(storage)?;
        self.quota.resized(self.size);
        self.handle.rewind().map_err(storage)?;
        Ok(CompletedCapture {
            file: self.handle,
            size: self.size,
            sha256: self.hash.finalize().into(),
            rows: self.rows,
            _lease: self.quota,
        })
    }
}

pub(super) struct CompletedCapture {
    file: File,
    pub(super) size: u64,
    sha256: [u8; 32],
    rows: u64,
    _lease: ExtentLease,
}

impl CompletedCapture {
    /// The callback may stage derived records. They can be used only after
    /// this returns successfully and the original passes its own checks.
    pub(super) fn replay(
        mut self,
        mut stage: impl FnMut(&[u8]) -> Result<(), AppError>,
    ) -> Result<u64, AppError> {
        let mut left = self.size;
        let mut frame = Vec::new();
        let mut hash = Sha256::new();
        for _ in 0..self.rows {
            let mut header = [0; HEADER_BYTES as usize];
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

fn capacity(required: u64, available: u64) -> AppError {
    AppError::Fixed(irmind_app::FixedAppError::StorageCaseStagingCapacity {
        required,
        available,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
