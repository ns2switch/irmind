//! Hashes the written bytes and optionally attributes I/O to the profile.
use crate::parquet_store::{ParquetProfile, profile::ConcurrencyPhase};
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
}
impl ProfiledFile {
    pub(super) fn new(inner: File, profile: Option<Arc<ParquetProfile>>) -> Self {
        Self {
            inner,
            profile,
            hash: Sha256::new(),
        }
    }
    pub(super) fn sync_and_identify(&self) -> io::Result<([u8; 32], u64)> {
        self.inner.sync_all()?;
        Ok((
            self.hash.clone().finalize().into(),
            self.inner.metadata()?.len(),
        ))
    }
    fn hash_written(&mut self, bytes: &[u8]) {
        let started = self.profile.as_ref().map(|_| Instant::now());
        self.hash.update(bytes);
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
        let written = self.measure(|file| file.write(bytes))?;
        self.hash_written(&bytes[..written]);
        Ok(written)
    }
    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.measure(|file| file.write_all(bytes))?;
        self.hash_written(bytes);
        Ok(())
    }
    fn write_vectored(&mut self, buffers: &[io::IoSlice<'_>]) -> io::Result<usize> {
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
    fn streamed_digest_matches_durable_file() -> io::Result<()> {
        let temporary = tempfile::NamedTempFile::new()?;
        let mut writer = ProfiledFile::new(temporary.reopen()?, None);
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
