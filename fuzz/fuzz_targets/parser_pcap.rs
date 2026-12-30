#![no_main]
use irmind_app::{
    CancellationToken, SourceDecoder,
    source_mapping::{DecodeBudget, DecodeInput, SourceInput, SourceMetadata, SourceReferenceV1},
};
use irmind_mod_parser_pcap::{CaptureFormat, CaptureReader, PcapSourceDecoder};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    if bytes.len() > 2 * 1024 * 1024 {
        return;
    }
    let _ = CaptureFormat::detect(bytes);
    if bytes.starts_with(&[0x1f, 0x8b]) {
        let cancel = CancellationToken::new();
        if let Ok(source) = SourceReferenceV1::file("synthetic.pcap.gz") {
            let metadata = SourceMetadata {
                source: &source,
                evidence_hash: [0; 32],
                time_context: None,
                cluster_context: None,
                cancel: &cancel,
            };
            let _ = PcapSourceDecoder.decode_with_budget(
                DecodeInput::Reader(SourceInput {
                    metadata,
                    reader: &mut &bytes[..],
                }),
                DecodeBudget::sequential()
                    .with_decoded_byte_ceiling(Some(2 * 1024 * 1024))
                    .with_packet_ceiling(Some(2048)),
                &mut |_| Ok(()),
            );
        }
    }
    if let Ok(mut reader) = CaptureReader::new(bytes) {
        while let Ok(Some(packet)) = reader.next_packet() {
            let _ = packet.projection();
        }
    }
});
