#![no_main]
use irmind_mod_parser_pcap::{CaptureFormat, CaptureReader};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    if bytes.len() > 2 * 1024 * 1024 {
        return;
    }
    let _ = CaptureFormat::detect(bytes);
    if let Ok(mut reader) = CaptureReader::new(bytes) {
        while let Ok(Some(packet)) = reader.next_packet() {
            let _ = packet.projection();
        }
    }
});
