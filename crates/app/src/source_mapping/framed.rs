//! Shared bounded framing mechanics. Source modules still own their format and time rules.
mod access;
pub use access::{access_log_fields, request_line, request_path};
mod text;
pub use text::text_frame;
mod csv;
mod json;
pub use csv::{csv_frame, csv_values};
mod time;
use super::{
    DecodeAnnotationsV1, DecodeBudget, SourceFormatV1, SourceMetadata, SourceRecordV1, SourceValue,
    ordered_decode::decode_ordered,
};
use crate::{AppError, FixedAppError, ParseReport, ParserIdentity};
use irmind_domain::{
    EventOrigin, EvidenceHash, IndexedTime, ParserLocation, Provenance, SourceMemberV1, Tainted,
};
pub use json::{
    decode_json_envelope_source, decode_json_named_envelope_source, decode_json_source,
    has_json_document_framing,
};
pub use time::source_datetime;

pub struct DecodedSourceFrame {
    pub fields: SourceValue,
    pub timestamp: Option<IndexedTime>,
    pub format: SourceFormatV1,
}
/// Accepts original decoded fields only, never a normalized `GraphRecord` projection.
pub struct SourceFrameEmitter<'a> {
    metadata: SourceMetadata<'a>,
    parser: String,
    version: String,
    source_hash: EvidenceHash,
    seen: u64,
    report: ParseReport,
}
impl<'a> SourceFrameEmitter<'a> {
    #[must_use]
    pub fn new(metadata: SourceMetadata<'a>, identity: ParserIdentity<'_>) -> Self {
        Self {
            metadata,
            parser: identity.name.to_owned(),
            version: identity.version.to_owned(),
            source_hash: EvidenceHash::from_bytes(metadata.evidence_hash),
            seen: 0,
            report: ParseReport {
                accepted: 0,
                rejected: 0,
                samples: Vec::new(),
                evtx: None,
            },
        }
    }
    pub fn frame(
        &mut self,
        bytes: &[u8],
        offset: Option<u64>,
        decoded: Result<DecodedSourceFrame, AppError>,
        emit: &mut dyn FnMut(Tainted<SourceRecordV1>) -> Result<(), AppError>,
    ) -> Result<(), AppError> {
        if self.metadata.cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        if self.seen >= 10_000_000 {
            return Err(limit());
        }
        let ordinal = self.seen;
        self.seen += 1;
        let record = decoded.and_then(|frame| self.record(frame, offset, ordinal));
        match record {
            Ok(record) => {
                emit(record)?;
                self.report.accepted += 1;
            }
            Err(AppError::Fixed(FixedAppError::SourceFormat | FixedAppError::SourceLimit)) => {
                self.reject(bytes);
            }
            Err(error) => return Err(error),
        }
        Ok(())
    }
    /// Frame input in one place, then decode the bounded payloads independently.
    pub fn decode_frames<T: Send>(
        &mut self,
        budget: DecodeBudget,
        mut next: impl FnMut() -> Result<Option<(Vec<u8>, Option<u64>, T)>, AppError>,
        decode: impl Fn(&[u8], T) -> Result<DecodedSourceFrame, AppError> + Sync,
        context_bytes: impl Fn(&T) -> usize,
        emit: &mut dyn FnMut(Tainted<SourceRecordV1>) -> Result<(), AppError>,
    ) -> Result<(), AppError> {
        let mut seen = self.seen;
        decode_ordered(
            budget,
            self.metadata.cancel,
            || {
                let Some(frame) = next()? else {
                    return Ok(None);
                };
                if seen >= 10_000_000 {
                    return Err(limit());
                }
                seen += 1;
                let weight = frame
                    .0
                    .len()
                    .saturating_add(context_bytes(&frame.2))
                    .saturating_mul(64);
                Ok(Some((frame, weight)))
            },
            |(bytes, offset, context)| {
                let result = decode(&bytes, context);
                (bytes, offset, result)
            },
            |(bytes, offset, decoded)| self.frame(&bytes, offset, decoded, emit),
        )
    }

    fn record(
        &self,
        frame: DecodedSourceFrame,
        offset: Option<u64>,
        ordinal: u64,
    ) -> Result<Tainted<SourceRecordV1>, AppError> {
        let record = self.report.accepted as u64;
        self.record_at(frame, offset, record, ordinal)
    }

    /// Recreate a previously validated source-order position from a private locator.
    pub fn record_at(
        &self,
        frame: DecodedSourceFrame,
        offset: Option<u64>,
        record: u64,
        ordinal: u64,
    ) -> Result<Tainted<SourceRecordV1>, AppError> {
        if record > ordinal || ordinal >= 10_000_000 {
            return Err(limit());
        }
        let origin = EventOrigin::try_new(
            self.source_hash.clone(),
            record,
            offset,
            &self.parser,
            &self.version,
        )
        .map_err(|_| invalid())?;
        let decoded = SourceRecordV1::try_from_source(
            origin,
            self.metadata.source.clone(),
            frame.timestamp,
            frame.format,
            frame.fields,
            DecodeAnnotationsV1::try_new(false, vec![SourceMemberV1 { ordinal, offset }], None)
                .map_err(|_| invalid())?,
        )
        .map_err(|_| invalid())?;
        let mut provenance = Provenance::new(
            self.metadata.evidence_hash,
            Some(record),
            self.metadata.source.kind(),
        );
        if let Some(offset) = offset {
            provenance = provenance.with_parser_location(
                ParserLocation::new(self.metadata.source.reference(), &self.parser, offset)
                    .map_err(|_| invalid())?,
            );
        }
        Ok(Tainted::from_external(decoded, provenance))
    }
    fn reject(&mut self, bytes: &[u8]) {
        self.report.rejected += 1;
        if self.report.samples.len() < 3 {
            self.report.samples.push(
                String::from_utf8_lossy(&bytes[..bytes.len().min(256)])
                    .chars()
                    .flat_map(char::escape_default)
                    .take(256)
                    .collect(),
            );
        }
    }
    #[must_use]
    pub fn finish(self) -> ParseReport {
        self.report
    }
}
fn invalid() -> AppError {
    AppError::Fixed(FixedAppError::SourceFormat)
}
fn limit() -> AppError {
    AppError::Fixed(FixedAppError::SourceLimit)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
