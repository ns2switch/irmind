//! Hashes the written bytes and optionally attributes I/O to the profile.
use crate::parquet_store::{ParquetProfile, mapped::ExtentLease, profile::ConcurrencyPhase};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, Write},
    sync::Arc,
    time::Instant,
};
pub(super) struct ProfiledFile {
    inner: File,
    profile: Option<Arc<ParquetProfile>>,
    hash: Sha256,
    bytes: u64,
    reservation: Option<ExtentLease>,
}
impl ProfiledFile {
    pub(super) fn new(
        inner: File,
        profile: Option<Arc<ParquetProfile>>,
        reservation: Option<ExtentLease>,
    ) -> Self {
        Self {
            inner,
            profile,
            hash: Sha256::new(),
            bytes: 0,
            reservation,
        }
    }
    pub(super) fn sync_and_identify(&mut self) -> io::Result<([u8; 32], u64)> {
        if let Some(reservation) = &mut self.reservation {
            reservation.trim(&self.inner, self.bytes)?;
        }
        self.inner.sync_all()?;
        Ok((
            self.hash.clone().finalize().into(),
            self.inner.metadata()?.len(),
        ))
    }
    pub(super) fn take_reservation(&mut self) -> Option<ExtentLease> {
        self.reservation.take()
    }

    fn reserve(&mut self, bytes: usize) -> io::Result<()> {
        if let Some(reservation) = &mut self.reservation {
            let end = self
                .bytes
                .checked_add(bytes as u64)
                .ok_or_else(|| io::Error::other("Parquet byte count overflow"))?;
            reservation
                .before_write(&self.inner, end)
                .map_err(io::Error::other)?;
        }
        Ok(())
    }

    fn hash_written(&mut self, bytes: &[u8]) {
        let started = self.profile.as_ref().map(|_| Instant::now());
        self.hash.update(bytes);
        self.bytes += bytes.len() as u64;
        if let (Some(profile), Some(started)) = (&self.profile, started) {
            profile.record_concurrency(ConcurrencyPhase::ArtifactHash, started.elapsed());
        }
    }
    fn measure<T>(&mut self, operation: impl FnOnce(&mut File) -> io::Result<T>) -> io::Result<T> {
        let Some(profile) = &self.profile else {
            return operation(&mut self.inner);
        };
        let started = Instant::now();
        let result = operation(&mut self.inner);
        profile.record_concurrency(ConcurrencyPhase::FileWrite, started.elapsed());
        result
    }
}
impl Write for ProfiledFile {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.reserve(bytes.len())?;
        let written = self.measure(|file| file.write(bytes))?;
        self.hash_written(&bytes[..written]);
        Ok(written)
    }
    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.reserve(bytes.len())?;
        self.measure(|file| file.write_all(bytes))?;
        self.hash_written(bytes);
        Ok(())
    }
    fn write_vectored(&mut self, buffers: &[io::IoSlice<'_>]) -> io::Result<usize> {
        let total = buffers
            .iter()
            .try_fold(0usize, |total, buffer| total.checked_add(buffer.len()))
            .ok_or_else(|| io::Error::other("Parquet byte count overflow"))?;
        self.reserve(total)?;
        let written = self.measure(|file| file.write_vectored(buffers))?;
        let mut remaining = written;
        for buffer in buffers {
            if remaining == 0 {
                break;
            }
            let len = remaining.min(buffer.len());
            self.hash_written(&buffer[..len]);
            remaining -= len;
        }
        Ok(written)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.measure(Write::flush)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parquet_writer_and_capture_share_physical_capacity() -> Result<(), Box<dyn std::error::Error>>
    {
        use crate::parquet_store::mapped::CaptureQuota;
        let root = tempfile::tempdir()?;
        let pool = CaptureQuota::new(root.path().to_owned(), 16, 0);
        let mut capture = pool.stage_capture()?;
        capture.append(&[b"gzipdata"])?;
        capture.read_handle()?;

        let temporary = tempfile::NamedTempFile::new_in(root.path())?;
        let mut writer = ProfiledFile::new(temporary.reopen()?, None, Some(pool.lease()));
        let too_large = writer
            .write_all(b"123456789")
            .err()
            .ok_or_else(|| io::Error::other("reservation unexpectedly succeeded"))?;
        let error = super::super::parquet_write_error(parquet::errors::ParquetError::External(
            Box::new(too_large),
        ));
        assert!(matches!(
            error,
            irmind_app::AppError::Fixed(irmind_app::FixedAppError::StorageCaseStagingCapacity {
                required: 9,
                available: 8
            })
        ));
        assert_eq!(temporary.as_file().metadata()?.len(), 0);

        writer.write_all(b"PAR1")?;
        let (sha, size) = writer.sync_and_identify()?;
        assert_eq!(size, 4);
        assert_eq!(sha, <[u8; 32]>::from(Sha256::digest(b"PAR1")));
        assert_eq!(std::fs::read(temporary.path())?, b"PAR1");
        Ok(())
    }

    #[test]
    fn streamed_digest_matches_durable_file() -> io::Result<()> {
        let temporary = tempfile::NamedTempFile::new()?;
        let mut writer = ProfiledFile::new(temporary.reopen()?, None, None);
        writer.write_all(b"PAR1")?;
        let written =
            writer.write_vectored(&[io::IoSlice::new(b"data"), io::IoSlice::new(b"more")])?;
        writer.write_all(&b"datamore"[written..])?;
        writer.write_all(b"PAR1")?;
        let (digest, size) = writer.sync_and_identify()?;
        let bytes = std::fs::read(temporary.path())?;
        assert_eq!(bytes, b"PAR1datamorePAR1");
        assert_eq!(size, 16);
        assert_eq!(digest, <[u8; 32]>::from(Sha256::digest(&bytes)));
        Ok(())
    }
}
