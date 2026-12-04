use evtx::{EvtxChunkData, checksum_ieee};
use std::io::{self, Read, Seek, SeekFrom};

const HEADER_BYTES: u64 = 4096;
const CHUNK_BYTES: usize = 65_536;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum InvalidSource {
    NotEvtx,
    InvalidHeader,
    InvalidChunk,
    NoValidChunks,
    Truncated,
}

impl std::fmt::Display for InvalidSource {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(match self {
            Self::NotEvtx => "not an EVTX file (incorrect magic)",
            Self::InvalidHeader => "invalid EVTX file header",
            Self::InvalidChunk => "invalid EVTX chunk in a clean file",
            Self::NoValidChunks => "no valid EVTX chunks",
            Self::Truncated => "truncated EVTX file",
        })
    }
}

impl std::error::Error for InvalidSource {}

impl InvalidSource {
    pub(super) const fn code(self) -> &'static str {
        match self {
            Self::NotEvtx => "not-evtx",
            Self::InvalidHeader => "invalid-header",
            Self::InvalidChunk => "invalid-chunk",
            Self::NoValidChunks => "no-valid-chunks",
            Self::Truncated => "truncated",
        }
    }
}

impl From<InvalidSource> for io::Error {
    fn from(error: InvalidSource) -> Self {
        Self::new(io::ErrorKind::InvalidData, error)
    }
}

/// One aligned chunk at a time from the authorized input descriptor.
pub(super) struct Source<R> {
    input: R,
    size: u64,
    next: u64,
    full_chunks: u64,
    dirty: bool,
    header_checksum_valid: bool,
    header_declares_empty: bool,
    valid_chunks: u64,
    empty_chunks: u64,
    invalid_chunks: u64,
}

impl<R: Read + Seek> Source<R> {
    pub(super) fn open(mut input: R) -> io::Result<Self> {
        let size = input.seek(SeekFrom::End(0))?;
        if size > crate::MAX_SOURCE {
            return Err(crate::invalid());
        }
        input.rewind()?;
        let mut magic = [0; 8];
        let prefix = &mut magic[..usize::try_from(size.min(8)).map_err(|_| crate::invalid())?];
        read_header(&mut input, prefix)?;
        if !b"ElfFile\0".starts_with(prefix) {
            return Err(InvalidSource::NotEvtx.into());
        }
        if size < HEADER_BYTES {
            return Err(InvalidSource::Truncated.into());
        }
        input.rewind()?;
        let mut header = [0; 128];
        read_header(&mut input, &mut header)?;
        if header[32..36] != 128u32.to_le_bytes()
            || header[38..40] != 3u16.to_le_bytes()
            || header[40..42] != 4096u16.to_le_bytes()
        {
            return Err(InvalidSource::InvalidHeader.into());
        }
        let dirty = header[120] & 1 != 0;
        let header_checksum_valid = header[124..128] == checksum_ieee(&header[..120]).to_le_bytes();
        if !dirty && !header_checksum_valid {
            return Err(InvalidSource::InvalidHeader.into());
        }
        let content = size - HEADER_BYTES;
        input.seek(SeekFrom::Start(HEADER_BYTES))?;
        Ok(Self {
            input,
            size,
            next: 0,
            full_chunks: content / CHUNK_BYTES as u64,
            dirty,
            header_checksum_valid,
            header_declares_empty: header[24..32] == 1u64.to_le_bytes(),
            valid_chunks: 0,
            empty_chunks: 0,
            invalid_chunks: 0,
        })
    }

    pub(super) const fn size(&self) -> u64 {
        self.size
    }

    fn truncated_tail(&self) -> bool {
        !(self.size - HEADER_BYTES).is_multiple_of(CHUNK_BYTES as u64)
    }

    pub(super) fn next_chunk(&mut self) -> io::Result<Option<EvtxChunkData>> {
        while self.next < self.full_chunks {
            let mut data = vec![0; CHUNK_BYTES];
            self.input.read_exact(&mut data)?;
            let index = self.next;
            self.next += 1;
            if data.iter().all(|byte| *byte == 0) {
                self.empty_chunks += 1;
                continue;
            }
            if let Some(mut chunk) = authenticated_chunk(data) {
                chunk.number = Some(index);
                self.valid_chunks += 1;
                return Ok(Some(chunk));
            }
            self.invalid_chunks += 1;
        }
        Ok(None)
    }

    pub(super) fn finish(&self, unavailable_chunks: u64) -> io::Result<()> {
        if self.valid_chunks > unavailable_chunks {
            if !self.dirty
                && !self.truncated_tail()
                && (self.invalid_chunks != 0 || unavailable_chunks != 0)
            {
                return Err(InvalidSource::InvalidChunk.into());
            }
            return Ok(());
        }
        if self.truncated_tail() {
            return Err(InvalidSource::Truncated.into());
        }
        if self.header_checksum_valid
            && self.header_declares_empty
            && self.invalid_chunks == 0
            && unavailable_chunks == 0
            && self.empty_chunks != 0
        {
            return Ok(());
        }
        Err(InvalidSource::NoValidChunks.into())
    }

    pub(super) fn diagnostic(
        &self,
        unavailable_chunks: u64,
    ) -> io::Result<Option<serde_json::Value>> {
        let valid = self
            .valid_chunks
            .checked_sub(unavailable_chunks)
            .ok_or_else(crate::invalid)?;
        Ok((self.dirty
            || self.truncated_tail()
            || self.invalid_chunks != 0
            || unavailable_chunks != 0)
            .then(|| {
                serde_json::json!({
                    "kind": "source_diagnostic",
                    "dirty": self.dirty,
                    "header_checksum_valid": self.header_checksum_valid,
                    "chunks_valid": valid,
                    "chunks_empty": self.empty_chunks,
                    "chunks_invalid": self.invalid_chunks + unavailable_chunks,
                    "chunks_truncated": u64::from(self.truncated_tail()),
                })
            }))
    }
}

fn read_header(input: &mut impl Read, bytes: &mut [u8]) -> io::Result<()> {
    input.read_exact(bytes).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            InvalidSource::Truncated.into()
        } else {
            error
        }
    })
}

fn authenticated_chunk(bytes: Vec<u8>) -> Option<EvtxChunkData> {
    let chunk = EvtxChunkData::new(bytes, false).ok()?;
    let mut header_bytes = [0; 504];
    header_bytes[..120].copy_from_slice(&chunk.data[..120]);
    header_bytes[120..].copy_from_slice(&chunk.data[128..512]);
    let records = chunk
        .data
        .get(512..chunk.header.free_space_offset as usize)?;
    // The dirty bit is a property of the file header. A flag in an individual
    // chunk cannot substitute for validating its checksums before decoding.
    (checksum_ieee(&header_bytes) == chunk.header.header_chunk_checksum
        && checksum_ieee(records) == chunk.header.events_checksum)
        .then_some(chunk)
}
