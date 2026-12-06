//! Optional I/O attribution; neither buffer boundaries nor bytes change.
use crate::parquet_store::{ParquetProfile, profile::ConcurrencyPhase};
use std::{
    fs::File,
    io::{self, Write},
    sync::Arc,
    time::Instant,
};
pub(super) struct ProfiledFile {
    inner: Option<File>,
    profile: Option<Arc<ParquetProfile>>,
}
impl ProfiledFile {
    pub(super) fn new(inner: File, profile: Option<Arc<ParquetProfile>>) -> Self {
        Self {
            inner: Some(inner),
            profile,
        }
    }
    pub(super) fn discard() -> Self {
        Self {
            inner: None,
            profile: None,
        }
    }
    fn measure<T>(
        &mut self,
        discarded: T,
        operation: impl FnOnce(&mut File) -> io::Result<T>,
    ) -> io::Result<T> {
        let Some(file) = &mut self.inner else {
            return Ok(discarded);
        };
        let Some(profile) = &self.profile else {
            return operation(file);
        };
        let started = Instant::now();
        let result = operation(file);
        profile.record_concurrency(ConcurrencyPhase::FileWrite, started.elapsed());
        result
    }
}
impl Write for ProfiledFile {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.measure(bytes.len(), |file| file.write(bytes))
    }
    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.measure((), |file| file.write_all(bytes))
    }
    fn write_vectored(&mut self, buffers: &[io::IoSlice<'_>]) -> io::Result<usize> {
        self.measure(buffers.iter().map(|buffer| buffer.len()).sum(), |file| {
            file.write_vectored(buffers)
        })
    }
    fn flush(&mut self) -> io::Result<()> {
        self.measure((), Write::flush)
    }
}
