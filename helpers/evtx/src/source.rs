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

/// A consistent clean header can identify the live window within the
/// physically allocated slots. Dirty headers can be stale and keep using
/// recovery based on physically valid chunks.
struct ActiveSlots {
    first: u64,
    count: u64,
    physical: u64,
}

impl ActiveSlots {
    fn from_header(header: &[u8; 128], physical: u64) -> Option<Self> {
        let first = u64::from_le_bytes(header[8..16].try_into().ok()?);
        let last = u64::from_le_bytes(header[16..24].try_into().ok()?);
        let count = u64::from(u16::from_le_bytes(header[42..44].try_into().ok()?));
        let logical_count = last.checked_sub(first)?.checked_add(1)?;
        if count == 0 || count >= physical || count != logical_count {
            return None;
        }
        Some(Self {
            first: first % physical,
            count,
            physical,
        })
    }

    fn contains(&self, slot: u64) -> bool {
        (slot + self.physical - self.first) % self.physical < self.count
    }
}

/// One aligned chunk at a time from the authorized input descriptor.
pub(super) struct Source<R> {
    input: R,
    size: u64,
    next: u64,
    full_chunks: u64,
    flags: u32,
    dirty: bool,
    header_checksum_valid: bool,
    header_declares_empty: bool,
    valid_chunks: u64,
    empty_chunks: u64,
    invalid_chunks: u64,
    active: Option<ActiveSlots>,
    inactive_nonzero: Vec<(u64, u64)>,
}

impl<R: Read + Seek> Source<R> {
    pub(super) fn open(mut input: R, historical: bool) -> io::Result<Self> {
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
        let flags = u32::from_le_bytes(header[120..124].try_into().map_err(|_| crate::invalid())?);
        let dirty = flags & 1 != 0;
        let header_checksum_valid = header[124..128] == checksum_ieee(&header[..120]).to_le_bytes();
        if !dirty && !header_checksum_valid {
            return Err(InvalidSource::InvalidHeader.into());
        }
        let content = size - HEADER_BYTES;
        let physical = content / CHUNK_BYTES as u64;
        let active = if !historical && !dirty && content.is_multiple_of(CHUNK_BYTES as u64) {
            ActiveSlots::from_header(&header, physical)
        } else {
            None
        };
        input.seek(SeekFrom::Start(HEADER_BYTES))?;
        Ok(Self {
            input,
            size,
            next: 0,
            full_chunks: physical,
            flags,
            dirty,
            header_checksum_valid,
            header_declares_empty: header[24..32] == 1u64.to_le_bytes(),
            valid_chunks: 0,
            empty_chunks: 0,
            invalid_chunks: 0,
            active,
            inactive_nonzero: Vec::new(),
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
            if self
                .active
                .as_ref()
                .is_some_and(|active| !active.contains(index))
            {
                if let Some((_, end)) = self
                    .inactive_nonzero
                    .last_mut()
                    .filter(|(_, end)| *end == index)
                {
                    *end += 1;
                } else {
                    self.inactive_nonzero.push((index, index + 1));
                }
                // Outside the active window this is not a failed active chunk.
                // Its original bytes are preserved and the parent signs the hash.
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
        let mut frame = serde_json::json!({
            "kind": "source_diagnostic",
            "flags": self.flags,
            "dirty": self.dirty,
            "header_checksum_valid": self.header_checksum_valid,
            "chunks_valid": valid,
            "chunks_empty": self.empty_chunks,
            "chunks_invalid": self.invalid_chunks + unavailable_chunks,
            "chunks_truncated": u64::from(self.truncated_tail()),
        });
        if !self.inactive_nonzero.is_empty() {
            frame["inactive_nonzero_slots"] = serde_json::json!(self.inactive_nonzero);
        }
        Ok(Some(frame))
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
