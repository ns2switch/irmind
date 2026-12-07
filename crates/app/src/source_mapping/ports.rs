use super::{SourceRecordV1, SourceReferenceV1};
use crate::{AppError, CancellationToken, ParseReport, ParserIdentity, ParserTimeContext};
use irmind_domain::Tainted;
use std::{fs::File, io::Read};

#[derive(Clone, Copy)]
pub struct SourceMetadata<'a> {
    pub source: &'a SourceReferenceV1,
    pub evidence_hash: [u8; 32],
    pub time_context: Option<&'a ParserTimeContext>,
    pub cluster_context: Option<&'a crate::SourceClusterContext>,
    pub cancel: &'a CancellationToken,
}

pub struct SourceInput<'a> {
    pub metadata: SourceMetadata<'a>,
    pub reader: &'a mut dyn Read,
}
pub struct SourceFileInput<'a> {
    pub metadata: SourceMetadata<'a>,
    pub file: &'a mut File,
}

/// The existing input modes carry the same authenticated source metadata.
pub enum DecodeInput<'a> {
    Reader(SourceInput<'a>),
    File(SourceFileInput<'a>),
}

impl<'a> DecodeInput<'a> {
    pub fn into_reader(self) -> SourceInput<'a> {
        match self {
            Self::Reader(input) => input,
            Self::File(input) => SourceInput {
                metadata: input.metadata,
                reader: input.file,
            },
        }
    }
}

/// Source decoding budget. The source worker counts toward the scheduling
/// allowance. A verified admission pass can also set a decoded-byte ceiling.
#[derive(Clone, Copy)]
pub struct DecodeBudget {
    workers: std::num::NonZeroUsize,
    queued_bytes: usize,
    decoded_byte_ceiling: Option<u64>,
    packet_ceiling: Option<u64>,
}

impl DecodeBudget {
    pub const fn sequential() -> Self {
        Self {
            workers: std::num::NonZeroUsize::MIN,
            queued_bytes: 0,
            decoded_byte_ceiling: None,
            packet_ceiling: None,
        }
    }

    pub const fn new(workers: std::num::NonZeroUsize, queued_bytes: usize) -> Self {
        Self {
            workers,
            queued_bytes,
            decoded_byte_ceiling: None,
            packet_ceiling: None,
        }
    }

    #[must_use]
    pub const fn with_decoded_byte_ceiling(mut self, ceiling: Option<u64>) -> Self {
        self.decoded_byte_ceiling = ceiling;
        self
    }

    pub const fn decoded_byte_ceiling(self) -> Option<u64> {
        self.decoded_byte_ceiling
    }

    #[must_use]
    pub const fn with_packet_ceiling(mut self, packet_ceiling: Option<u64>) -> Self {
        self.packet_ceiling = packet_ceiling;
        self
    }

    pub const fn packet_ceiling(self) -> Option<u64> {
        self.packet_ceiling
    }

    pub const fn workers(self) -> usize {
        self.workers.get()
    }

    pub const fn queued_bytes(self) -> usize {
        self.queued_bytes
    }
}

/// Format decoding only. The caller authenticates the same opened bytes before
/// committing. Implementations retain their own stricter resource limits.
pub trait SourceDecoder: Send + Sync {
    /// Whether this decoder supports a read-only second traversal to measure staging.
    fn measures_staging(&self, _source: &str) -> bool {
        false
    }

    fn identity(&self) -> ParserIdentity<'_>;
    /// Optional bounded resource preflight. The coordinator rewinds the same
    /// read-only file and authenticates actual ingestion independently.
    fn normalized_source_budget(
        &self,
        _file: &mut File,
        _cancel: &CancellationToken,
    ) -> Result<Option<super::NormalizedSourceBudget>, AppError> {
        Ok(None)
    }
    /// Packet admission is read-only. The caller hashes the original bytes
    /// as they are read through this handle.
    fn packet_source_budget(
        &self,
        _reader: &mut dyn Read,
        _cancel: &CancellationToken,
    ) -> Result<super::NormalizedSourceBudget, AppError> {
        Err(AppError::Fixed(crate::FixedAppError::SourceFormat))
    }
    fn compact_ordering(&self) -> Option<&dyn super::CompactSourceOrdering> {
        None
    }
    fn source_parallelism(&self) -> crate::SourceParallelism {
        crate::SourceParallelism::Concurrent
    }
    fn needs_random_access(&self, _source: &str, _sample: &[u8]) -> bool {
        false
    }
    fn decode_reader(
        &self,
        input: SourceInput<'_>,
        emit: &mut dyn FnMut(Tainted<SourceRecordV1>) -> Result<(), AppError>,
    ) -> Result<ParseReport, AppError>;

    /// Formats that can decode independent frames may use the assigned slots.
    /// The default preserves the decoder's existing sequential behavior.
    fn decode_with_budget(
        &self,
        input: DecodeInput<'_>,
        _budget: DecodeBudget,
        emit: &mut dyn FnMut(Tainted<SourceRecordV1>) -> Result<(), AppError>,
    ) -> Result<ParseReport, AppError> {
        match input {
            DecodeInput::Reader(input) => self.decode_reader(input, emit),
            DecodeInput::File(input) => self.decode_local_file(input, emit),
        }
    }

    fn decode_local_file(
        &self,
        input: SourceFileInput<'_>,
        emit: &mut dyn FnMut(Tainted<SourceRecordV1>) -> Result<(), AppError>,
    ) -> Result<ParseReport, AppError> {
        self.decode_reader(
            SourceInput {
                metadata: input.metadata,
                reader: input.file,
            },
            emit,
        )
    }
}
