mod record;

use crate::{CaptureError, CaptureFormat, CaptureLimit, CaptureReader};
use irmind_app::{
    AppError, FixedAppError, LogParser, ParseReport, ParserConfidence, ParserIdentity,
    SourceDecoder, StreamingEventParser,
    modules::{Module, ModuleConfig, ModuleManifest, ModulePort, ModuleRegistry},
    source_mapping::{BoundedSourceReader, NormalizedSourceBudget, SourceInput, SourceRecordV1},
};
use irmind_domain::Tainted;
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
        SourceInput { metadata, reader }: SourceInput<'_>,
        emit: &mut dyn FnMut(Tainted<SourceRecordV1>) -> Result<(), AppError>,
    ) -> Result<ParseReport, AppError> {
        let mut reader = BoundedSourceReader::new(
            reader,
            metadata.cancel,
            NormalizedSourceBudget::MAX_DECODED_BYTES,
        );
        let result = decode(&mut reader, metadata, emit);
        if metadata.cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        if reader.exceeded() {
            return Err(AppError::Fixed(FixedAppError::SourceLimit));
        }
        result
    }
}

fn decode(
    read: impl Read,
    metadata: irmind_app::source_mapping::SourceMetadata<'_>,
    emit: &mut dyn FnMut(Tainted<SourceRecordV1>) -> Result<(), AppError>,
) -> Result<ParseReport, AppError> {
    let mut capture = CaptureReader::new(read).map_err(capture_error)?;
    while let Some(packet) = capture.next_packet().map_err(capture_error)? {
        emit(record::source_packet(packet, metadata, true)?)?;
    }
    let stats = capture.stats();
    Ok(ParseReport {
        accepted: usize::try_from(stats.packets).map_err(|_| invalid_source())?,
        rejected: u64::from(stats.incomplete_tail),
        samples: stats
            .incomplete_tail
            .then(|| vec![CUT_NOTICE.into()])
            .unwrap_or_default(),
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
