mod record;
#[cfg(test)]
mod tests;

use crate::{CaptureError, CaptureFormat, CaptureReader};
use irmind_app::{
    AppError, CancellationToken, FixedAppError, LogParser, ParseReport, ParserConfidence,
    ParserIdentity, SourceDecoder, StreamingEventParser,
    modules::{Module, ModuleConfig, ModuleManifest, ModulePort, ModuleRegistry},
    source_mapping::{
        BoundedSourceReader, DecodeBudget, DecodeInput, NormalizedExpansionProfile,
        NormalizedSourceBudget, SourceInput, SourceRecordV1,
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
const MAX_TRACKED_DATES: usize = 4096;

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
        let decoded;
        let prefix = if gzip::is_gzip(sample) {
            decoded = gzip::sample(sample);
            &decoded
        } else {
            sample
        };
        CaptureFormat::detect(prefix).and_then(|_| ParserConfidence::new(100).ok())
    }
}

impl SourceDecoder for PcapSourceDecoder {
    fn identity(&self) -> ParserIdentity<'_> {
        ParserIdentity {
            name: PARSER,
            version: VERSION,
        }
    }

    fn normalized_source_budget(
        &self,
        file: &mut std::fs::File,
        cancel: &CancellationToken,
    ) -> Result<Option<NormalizedSourceBudget>, AppError> {
        packet_source_budget(file, cancel).map(Some)
    }

    fn decode_reader(
        &self,
        input: SourceInput<'_>,
        emit: &mut dyn FnMut(Tainted<SourceRecordV1>) -> Result<(), AppError>,
    ) -> Result<ParseReport, AppError> {
        // Original replay has already authenticated the source and still uses
        // the absolute decoded-byte limit. Admission requires its own ceiling.
        let budget = DecodeBudget::sequential()
            .with_decoded_byte_ceiling(Some(NormalizedSourceBudget::MAX_DECODED_BYTES));
        decode_input(input, budget, emit)
    }

    fn decode_with_budget(
        &self,
        input: DecodeInput<'_>,
        budget: DecodeBudget,
        emit: &mut dyn FnMut(Tainted<SourceRecordV1>) -> Result<(), AppError>,
    ) -> Result<ParseReport, AppError> {
        decode_input(input.into_reader(), budget, emit)
    }
}

fn packet_source_budget(
    reader: &mut dyn Read,
    cancel: &CancellationToken,
) -> Result<NormalizedSourceBudget, AppError> {
    let (compressed, replay) = gzip::prefix(reader)?;
    let ceiling = NormalizedSourceBudget::MAX_DECODED_BYTES;
    if compressed {
        let mut reader = gzip::reader(replay, cancel, ceiling);
        let result = measure_capture(&mut reader).map_err(|error| match error {
            AppError::Storage(_) => invalid_source(),
            other => other,
        });
        gzip::check(&reader, cancel, result)
    } else {
        let mut reader = BoundedSourceReader::new(std::io::BufReader::new(replay), cancel, ceiling);
        let result = measure_capture(&mut reader);
        check_plain(&reader, cancel, result)
    }
}

fn decode_input(
    SourceInput { metadata, reader }: SourceInput<'_>,
    budget: DecodeBudget,
    emit: &mut dyn FnMut(Tainted<SourceRecordV1>) -> Result<(), AppError>,
) -> Result<ParseReport, AppError> {
    let (compressed, replay) = gzip::prefix(reader)?;
    let ceiling = budget.decoded_byte_ceiling();
    if compressed {
        let ceiling = ceiling.ok_or_else(invalid_source)?;
        let mut reader = gzip::reader(replay, metadata.cancel, ceiling);
        let mut emission_failed = false;
        let result = decode(
            &mut reader,
            metadata,
            false,
            budget.packet_ceiling(),
            &mut |record| {
                let result = emit(record);
                emission_failed |= result.is_err();
                result
            },
        );
        if emission_failed {
            return result;
        }
        return gzip::check(
            &reader,
            metadata.cancel,
            result.map_err(|error| match error {
                AppError::Storage(_) => invalid_source(),
                other => other,
            }),
        );
    }
    let ceiling = ceiling.unwrap_or(NormalizedSourceBudget::MAX_DECODED_BYTES);
    let mut reader =
        BoundedSourceReader::new(std::io::BufReader::new(replay), metadata.cancel, ceiling);
    let mut emission_failed = false;
    let result = decode(
        &mut reader,
        metadata,
        true,
        budget.packet_ceiling(),
        &mut |record| {
            let result = emit(record);
            emission_failed |= result.is_err();
            result
        },
    );
    if emission_failed {
        return result;
    }
    check_plain(&reader, metadata.cancel, result)
}

fn check_plain<R: Read, T>(
    reader: &BoundedSourceReader<'_, R>,
    cancel: &CancellationToken,
    result: Result<T, AppError>,
) -> Result<T, AppError> {
    if cancel.is_cancelled() {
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
    packet_ceiling: Option<u64>,
    emit: &mut dyn FnMut(Tainted<SourceRecordV1>) -> Result<(), AppError>,
) -> Result<ParseReport, AppError> {
    let mut capture = CaptureReader::new(read).map_err(capture_error)?;
    while let Some(packet) = capture.next_packet().map_err(capture_error)? {
        if packet_ceiling.is_some_and(|count| packet.header.index >= count) {
            return Err(AppError::Fixed(FixedAppError::SourceLimit));
        }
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

fn measure_capture(read: impl Read) -> Result<NormalizedSourceBudget, AppError> {
    let mut capture = CaptureReader::new(read).map_err(capture_error)?;
    let mut row_bytes = 0_u64;
    let mut previous = None;
    let mut needs_sort = false;
    let mut days = std::collections::BTreeSet::new();
    while let Some(packet) = capture.next_packet().map_err(capture_error)? {
        let instant =
            record::packet_time(packet.header.time)?.map(irmind_app::IndexedTime::instant);
        let order = (instant.is_none(), instant);
        needs_sort |= previous.is_some_and(|last| last > order);
        previous = Some(order);
        if days.len() <= MAX_TRACKED_DATES {
            days.insert(instant.map(|value| value.unix_micros().div_euclid(86_400_000_000)));
        }
        row_bytes = row_bytes
            .checked_add(packet_row_allowance(&packet))
            .ok_or(AppError::Fixed(FixedAppError::SourceLimit))?;
    }
    let packets = capture.stats().packets;
    let date_partitions = if days.len() <= MAX_TRACKED_DATES {
        days.len() as u64
    } else {
        packets
    };
    NormalizedSourceBudget::try_new(
        capture.bytes_read(),
        NormalizedExpansionProfile::PcapPackets {
            packets,
            row_bytes,
            date_partitions,
            needs_sort,
        },
    )
}

fn packet_row_allowance(packet: &crate::Packet<'_>) -> u64 {
    // Fixed bounded row metadata, IP projections and counters. The selected
    // application fields depend on the complete bytes in this packet. DNS
    // uses the expanded names, as compression pointers can repeat a name.
    let app = match packet.projection().application {
        None => 0,
        Some(crate::ApplicationMetadata::Http(identity)) => {
            256 + 8
                * (identity.uri.len() + identity.method.len() + identity.host.map_or(0, str::len))
        }
        Some(crate::ApplicationMetadata::Tls(identity)) => {
            256 + 4
                * (identity.sni.map_or(0, str::len)
                    + identity
                        .alpn
                        .iter()
                        .map(|name| name.len() + 8)
                        .sum::<usize>())
        }
        Some(crate::ApplicationMetadata::Dns(message)) => {
            256 + 4 * message.name.len()
                + message
                    .answers
                    .iter()
                    .map(|answer| {
                        96 + 4 * (answer.name.len() + answer.value.as_ref().map_or(0, String::len))
                    })
                    .sum::<usize>()
        }
    };
    2624 + app as u64
}

fn capture_error(error: CaptureError) -> AppError {
    match error {
        CaptureError::Limit(_) => AppError::Fixed(FixedAppError::SourceLimit),
        CaptureError::Read(_) => AppError::Storage("capture source read failed".into()),
        CaptureError::InvalidFraming | CaptureError::InvalidHeader => invalid_source(),
    }
}

fn invalid_source() -> AppError {
    AppError::Fixed(FixedAppError::SourceFormat)
}
