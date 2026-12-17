//! Private spill frames for experimenting with deferred `CloudTrail` source hashes.
use super::{AppError, SourceReferenceV1, invalid_source};
use irmind_app::source_mapping::json::{
    SourceJsonLimits, decode_json_fields, render_source_fields,
};
use irmind_domain::{
    DecodeAnnotationsV1, EventOrigin, EvidenceHash, IndexedInstant, IndexedTime,
    SourceDiscriminator, SourceFormatV1, SourceKind, SourceRecordV1, TimePrecision,
};
use std::collections::BTreeMap;

const PARSER: &str = "parser-json";
const PARSER_VERSION: &str = "json-source-v1";
const FORMAT: &str = "json";
const FORMAT_VERSION: &str = "source-json-v1";

pub(super) fn encode(row: &SourceRecordV1) -> Result<Vec<u8>, AppError> {
    let origin = row.origin();
    let annotations = row.annotations();
    let reference = row.reference();
    if origin.parser() != PARSER
        || origin.parser_version() != PARSER_VERSION
        || origin.offset().is_some()
        || reference.kind() != SourceKind::File
        || reference.acquisition().is_some()
        || annotations.partial()
        || !annotations.members().is_empty()
        || annotations.raw().is_some()
        || row.cluster_identity().is_some()
        || row.format() != &format(row.fields())?
    {
        return Err(invalid_source());
    }

    let fields = render_source_fields(row.fields()).map_err(|_| invalid_source())?;
    let mut frame = Vec::with_capacity(fields.len() + 21);
    frame.extend_from_slice(&origin.record().to_be_bytes());
    if let Some(time) = row.timestamp() {
        frame.extend_from_slice(&[1, time.precision().code(), u8::from(time.inferred())]);
        frame.extend_from_slice(&time.instant().unix_micros().to_be_bytes());
        frame.extend_from_slice(&time.instant().submicro_nanos().to_be_bytes());
    } else {
        frame.push(0);
    }
    frame.extend_from_slice(fields.as_bytes());
    Ok(frame)
}

pub(super) fn decode(
    frame: &[u8],
    source: &SourceReferenceV1,
    digest: &EvidenceHash,
    expected: u64,
) -> Result<SourceRecordV1, AppError> {
    let (ordinal, body) = frame.split_first_chunk().ok_or_else(invalid_source)?;
    if u64::from_be_bytes(*ordinal) != expected {
        return Err(invalid_source());
    }
    let (present, body) = body.split_first().ok_or_else(invalid_source)?;
    let (timestamp, fields) = match *present {
        0 => (None, body),
        1 => {
            let (time, body) = body.split_first_chunk().ok_or_else(invalid_source)?;
            (Some(decode_time(time)?), body)
        }
        _ => return Err(invalid_source()),
    };
    let fields =
        decode_json_fields(fields, SourceJsonLimits::default()).map_err(|_| invalid_source())?;
    let origin = EventOrigin::try_new(digest.clone(), expected, None, PARSER, PARSER_VERSION)
        .map_err(|_| invalid_source())?;
    SourceRecordV1::try_from_source(
        origin,
        source.clone(),
        timestamp,
        format(&fields)?,
        fields,
        DecodeAnnotationsV1::default(),
    )
    .map_err(|_| invalid_source())
}

fn decode_time(bytes: &[u8; 12]) -> Result<IndexedTime, AppError> {
    let precision = TimePrecision::from_code(bytes[0]).map_err(|_| invalid_source())?;
    let inferred = match bytes[1] {
        0 => false,
        1 => true,
        _ => return Err(invalid_source()),
    };
    let micros = bytes[2..10].try_into().map_err(|_| invalid_source())?;
    let nanos = bytes[10..12].try_into().map_err(|_| invalid_source())?;
    let instant = IndexedInstant::new(i64::from_be_bytes(micros), u16::from_be_bytes(nanos))
        .map_err(|_| invalid_source())?;
    IndexedTime::new(instant, precision, inferred).map_err(|_| invalid_source())
}

fn format(fields: &irmind_domain::SourceValue) -> Result<SourceFormatV1, AppError> {
    let mut discriminators = BTreeMap::new();
    if let Some(provider) = fields
        .field("provider")
        .and_then(irmind_domain::SourceValue::as_text)
    {
        discriminators.insert(SourceDiscriminator::Provider, provider.to_owned());
    }
    SourceFormatV1::try_new(FORMAT, FORMAT_VERSION, discriminators).map_err(|_| invalid_source())
}
