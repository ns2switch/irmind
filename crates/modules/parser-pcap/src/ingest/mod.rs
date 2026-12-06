mod record;
#[cfg(test)]
mod tests;

use crate::{CaptureError, CaptureFormat, CaptureLimit, CaptureReader};
use irmind_app::{
    AppError, FixedAppError, LogParser, ParseReport, ParserConfidence, ParserIdentity,
    SourceDecoder, StreamingEventParser,
    modules::{Module, ModuleConfig, ModuleManifest, ModulePort, ModuleRegistry},
    source_mapping::{
        BoundedSourceReader, DecodeBudget, DecodeInput, NormalizedSourceBudget, SourceInput,
        SourceRecordV1,
    },
};
use irmind_domain::Tainted;
use irmind_mod_parser_json::gzip;
use std::io::Read;
use std::sync::Arc;

const PARSER: &str = "parser-pcap";
const VERSION: &str = "pcap-source-v1";
const FORMAT: &str = "pcap-capture";
const CUT_NOTICE: &str = "pcap:incomplete-tail";

pub struct PcapParser;
pub struct PcapSourceDecoder;

impl Module for PcapParser {
    fn manifest(&self) -> &'static ModuleManifest {
        static MANIFEST: ModuleManifest = ModuleManifest {
            id: PARSER,
            version: "0.1.0",
            ports: &[ModulePort::EventParser, ModulePort::SourceDecoder],
            tools: &[],
            config: &[],
        };
        &MANIFEST
    }

    fn register(
        self: Box<Self>,
        registry: &mut ModuleRegistry,
        _: &ModuleConfig,
    ) -> Result<(), AppError> {
        registry.add_source_decoder(Arc::new(PcapSourceDecoder))?;
        registry.add_parser(self)
    }
}

impl StreamingEventParser for PcapParser {
    fn parser_name(&self) -> &'static str {
        PARSER
    }

    fn streaming_version(&self) -> &'static str {
        VERSION
    }
}

impl LogParser for PcapParser {
    fn description(&self) -> &'static str {
        "Offline PCAP and PCAPNG network captures"
    }

    fn detect(&self, _: &str, sample: &[u8]) -> Option<ParserConfidence> {
        CaptureFormat::detect(sample).and_then(|_| ParserConfidence::new(100).ok())
    }
}

impl SourceDecoder for PcapSourceDecoder {
    fn identity(&self) -> ParserIdentity<'_> {
        ParserIdentity {
            name: PARSER,
            version: VERSION,
        }
    }

    fn decode_reader(
        &self,
        input: SourceInput<'_>,
        emit: &mut dyn FnMut(Tainted<SourceRecordV1>) -> Result<(), AppError>,
    ) -> Result<ParseReport, AppError> {
        // Original replay has already authenticated the source and still uses
        // the absolute decoded-byte limit. Admission requires its own ceiling.
        decode_input(input, Some(NormalizedSourceBudget::MAX_DECODED_BYTES), emit)
    }

    fn decode_with_budget(
        &self,
        input: DecodeInput<'_>,
        budget: DecodeBudget,
        emit: &mut dyn FnMut(Tainted<SourceRecordV1>) -> Result<(), AppError>,
    ) -> Result<ParseReport, AppError> {
        decode_input(input.into_reader(), budget.decoded_byte_ceiling(), emit)
    }
}

fn decode_input(
    SourceInput { metadata, reader }: SourceInput<'_>,
    ceiling: Option<u64>,
    emit: &mut dyn FnMut(Tainted<SourceRecordV1>) -> Result<(), AppError>,
) -> Result<ParseReport, AppError> {
    let (compressed, replay) = gzip::prefix(reader)?;
    if compressed {
        let ceiling = ceiling.ok_or_else(invalid_source)?;
        let mut reader = gzip::reader(replay, metadata.cancel, ceiling);
        let mut emission_failed = false;
        let result = decode(&mut reader, metadata, false, &mut |record| {
            let result = emit(record);
            emission_failed |= result.is_err();
            result
        });
        if emission_failed {
            return result;
        }
        return gzip::check(&reader, metadata.cancel, result);
    }
    let ceiling = ceiling.unwrap_or(NormalizedSourceBudget::MAX_DECODED_BYTES);
    let mut reader = BoundedSourceReader::new(replay, metadata.cancel, ceiling);
    let mut emission_failed = false;
    let result = decode(&mut reader, metadata, true, &mut |record| {
        let result = emit(record);
        emission_failed |= result.is_err();
        result
    });
    if emission_failed {
        return result;
    }
    if metadata.cancel.is_cancelled() {
        return Err(AppError::Cancelled);
    }
    if reader.exceeded() {
        return Err(AppError::Fixed(FixedAppError::SourceLimit));
    }
    result
}

fn decode(
    read: impl Read,
    metadata: irmind_app::source_mapping::SourceMetadata<'_>,
    physical: bool,
    emit: &mut dyn FnMut(Tainted<SourceRecordV1>) -> Result<(), AppError>,
) -> Result<ParseReport, AppError> {
    let mut capture = CaptureReader::new(read).map_err(capture_error)?;
    while let Some(packet) = capture.next_packet().map_err(capture_error)? {
        emit(record::source_packet(&packet, metadata, physical)?)?;
    }
    let stats = capture.stats();
    Ok(ParseReport {
        accepted: usize::try_from(stats.packets).map_err(|_| invalid_source())?,
        rejected: u64::from(stats.incomplete_tail),
        samples: if stats.incomplete_tail {
            vec![CUT_NOTICE.into()]
        } else {
            Vec::new()
        },
        evtx: None,
    })
}

fn capture_error(error: CaptureError) -> AppError {
    match error {
        CaptureError::Limit(CaptureLimit::PacketCount) => {
            AppError::Fixed(FixedAppError::PcapPacketLimit)
        }
        CaptureError::Limit(_) => AppError::Fixed(FixedAppError::SourceLimit),
        CaptureError::Read(_) => AppError::Storage("capture source read failed".into()),
        CaptureError::InvalidFraming | CaptureError::InvalidHeader => invalid_source(),
    }
}

fn invalid_source() -> AppError {
    AppError::Fixed(FixedAppError::SourceFormat)
}
