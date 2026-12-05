use std::io::{self, Read};

use crate::{
    ByteOrder, CaptureError, CaptureFormat, CaptureLimit, CaptureReader, CaptureTime, ClockScale,
    Fragment, NetworkNotice, Transport,
};

const CLASSIC: [u8; 24] = [
    0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 0, 0, 1, 0, 0, 0,
];
const SECTION: [u8; 28] = [
    10, 13, 13, 10, 28, 0, 0, 0, 77, 60, 43, 26, 1, 0, 0, 0, 255, 255, 255, 255, 255, 255, 255,
    255, 28, 0, 0, 0,
];

struct Split<R>(R);

impl<R: Read> Read for Split<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min(1);
        self.0.read(&mut buf[..n])
    }
}

fn append_packet(capture: &mut Vec<u8>, seconds: u32, length: u32, data: &[u8]) {
    for value in [seconds, 123, length, length] {
        capture.extend(value.to_le_bytes());
    }
    capture.extend(data);
}

fn block(kind: u32, body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(12 + body.len()).unwrap();
    let mut result = Vec::new();
    result.extend(kind.to_le_bytes());
    result.extend(len.to_le_bytes());
    result.extend(body);
    result.extend(len.to_le_bytes());
    result
}

fn idb() -> Vec<u8> {
    let mut body = vec![
        1, 0, 0, 0, 255, 255, 0, 0, // Interface fields
        9, 0, 1, 0, 0x8a, 0, 0, 0, // 2^-10 s
        14, 0, 8, 0, // Offset -1 second
    ];
    body.extend((-1_i64).to_le_bytes());
    body.extend([0; 4]);
    block(1, &body)
}

fn epb(interface: u32, ticks: u32) -> Vec<u8> {
    let mut body = Vec::new();
    for value in [interface, 0, ticks, 3, 4] {
        body.extend(value.to_le_bytes());
    }
    body.extend([1, 2, 3, 0]);
    block(6, &body)
}

#[test]
fn magic_selection_uses_only_capture_prefix() {
    for magic in [
        [0xd4, 0xc3, 0xb2, 0xa1],
        [0xa1, 0xb2, 0xc3, 0xd4],
        [0x4d, 0x3c, 0xb2, 0xa1],
        [0xa1, 0xb2, 0x3c, 0x4d],
    ] {
        assert_eq!(CaptureFormat::detect(&magic), Some(CaptureFormat::Pcap));
    }
    assert_eq!(CaptureFormat::detect(&SECTION), Some(CaptureFormat::PcapNg));
    assert_eq!(CaptureFormat::detect(&[0x1f, 0x8b]), None);
    assert_eq!(CaptureFormat::detect(&[0; 4]), None);
}

#[test]
fn split_classic_reads_distinguish_ordinal_snapshot_and_tail() {
    let mut data = CLASSIC.to_vec();
    append_packet(&mut data, 18, 2, &[1, 2]);
    append_packet(&mut data, 17, 1, &[3]);
    data[54..58].copy_from_slice(&5_u32.to_le_bytes());
    append_packet(&mut data, 19, 9, &[1]);
    let mut capture = CaptureReader::new(Split(&data[..])).unwrap();

    let packet = capture.next_packet().unwrap().unwrap();
    assert_eq!(packet.header.index, 0);
    assert_eq!(packet.header.offset, 24);
    assert_eq!(packet.header.byte_order, ByteOrder::Little);
    assert_eq!(packet.header.time.unix_ns(), Some(18_000_123_000));
    assert!(!packet.header.time_regressed);
    assert!(!packet.header.snapshot_truncated());
    assert_eq!(packet.data, &[1, 2]);

    let packet = capture.next_packet().unwrap().unwrap();
    assert_eq!(packet.header.index, 1);
    assert_eq!(packet.header.offset, 42);
    assert!(packet.header.time_regressed);
    assert!(packet.header.snapshot_truncated());
    assert_eq!(packet.data, &[3]);

    assert!(capture.next_packet().unwrap().is_none());
    assert!(capture.stats().incomplete_tail);
    assert_eq!(capture.stats().packets, 2);
    assert!(capture.next_packet().unwrap().is_none());
}

#[test]
fn pcapng_checks_interface_and_trailer_and_keeps_unknown_blocks_out_of_ordinals() {
    let mut data = SECTION.to_vec();
    data.extend(idb());
    data.extend(block(10, &[0; 32]));
    let offset = u64::try_from(data.len()).unwrap();
    data.extend(epb(0, 1536));
    let mut wrong_trailer = epb(0, 2048);
    let last = wrong_trailer.len() - 1;
    wrong_trailer[last] = 3;
    data.extend(wrong_trailer);

    let mut capture = CaptureReader::new(Split(&data[..])).unwrap();
    let packet = capture.next_packet().unwrap().unwrap();
    assert_eq!(packet.header.offset, offset);
    assert_eq!(packet.header.index, 0);
    assert_eq!(
        packet.header.time,
        CaptureTime::Observed {
            ticks: 1536,
            scale: ClockScale::Binary(10),
            offset_seconds: -1,
            unix_ns: 500_000_000,
        }
    );
    assert!(packet.header.snapshot_truncated());
    assert_eq!(packet.data, &[1, 2, 3]);
    assert!(matches!(
        capture.next_packet(),
        Err(CaptureError::InvalidFraming)
    ));
    assert_eq!(capture.stats().control_blocks, 3);
    assert_eq!(capture.stats().unknown_control_blocks, 1);
    assert_eq!(capture.stats().packets, 1);
    assert!(!capture.stats().incomplete_tail);
    assert!(capture.next_packet().unwrap().is_none());
}

#[test]
fn pcapng_resets_interfaces_on_new_section() {
    let mut data = SECTION.to_vec();
    data.extend(idb());
    data.extend(SECTION);
    data.extend(epb(0, 0));
    let mut capture = CaptureReader::new(&data[..]).unwrap();
    assert!(matches!(
        capture.next_packet(),
        Err(CaptureError::InvalidFraming)
    ));
    assert_eq!(capture.stats().packets, 0);
}

#[test]
fn broken_first_headers_and_an_oversize_record_fail() {
    for start in [&CLASSIC[..23], &SECTION[..27], &[0; 24]] {
        assert!(matches!(
            CaptureReader::new(start),
            Err(CaptureError::InvalidHeader)
        ));
    }
    let mut data = CLASSIC.to_vec();
    append_packet(&mut data, 0, 1_048_577, &[]);
    let mut capture = CaptureReader::new(&data[..]).unwrap();
    assert!(matches!(
        capture.next_packet(),
        Err(CaptureError::Limit(CaptureLimit::FrameLength))
    ));
    assert!(!capture.stats().incomplete_tail);
}

#[test]
fn a_read_error_is_not_an_eof_recovery() {
    struct Fault;
    impl Read for Fault {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("untrusted detail"))
        }
    }
    let mut capture = CaptureReader::new((&CLASSIC[..]).chain(Fault)).unwrap();
    let error = capture.next_packet().err().unwrap();
    assert!(matches!(error, CaptureError::Read(io::ErrorKind::Other)));
    assert_eq!(error.to_string(), "The capture could not be read.");
    assert!(!capture.stats().incomplete_tail);
}

fn framed_network(payload: &[u8]) -> Vec<u8> {
    let mut capture = CLASSIC.to_vec();
    append_packet(
        &mut capture,
        17,
        u32::try_from(payload.len()).unwrap(),
        payload,
    );
    capture
}

fn udp_ipv4() -> [u8; 28] {
    [
        0x45, 0, 0, 28, 0, 1, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 198, 51, 100, 2, 0x30, 0x39, 0, 53,
        0, 8, 0, 0,
    ]
}

#[test]
fn qinq_checks_each_tpid_before_inspecting_the_inner_packet() {
    let mut payload = vec![0; 12];
    payload.extend([0x88, 0xa8, 0, 7, 0x81, 0, 0, 8, 0x08, 0]);
    payload.extend(udp_ipv4());
    let capture = framed_network(&payload);
    let mut reader = CaptureReader::new(&capture[..]).unwrap();
    let metadata = reader.next_packet().unwrap().unwrap().network();
    assert_eq!(metadata.vlan_ids, [Some(7), Some(8)]);
    assert!(matches!(
        metadata.ip.unwrap().transport,
        Some(Transport::Udp {
            source_port: 12345,
            destination_port: 53
        })
    ));

    // Reproduce the 802.1Q outer tag and unsupported inner type from B0.
    payload[12..14].copy_from_slice(&0x8100_u16.to_be_bytes());
    payload[16..18].copy_from_slice(&0x8800_u16.to_be_bytes());
    let capture = framed_network(&payload);
    let mut reader = CaptureReader::new(&capture[..]).unwrap();
    let metadata = reader.next_packet().unwrap().unwrap().network();
    assert_eq!(metadata.vlan_ids, [Some(7), None]);
    assert!(metadata.ip.is_none());
    assert_eq!(metadata.notice, Some(NetworkNotice::UnsupportedNetwork));
}

#[test]
fn ipv4_and_ipv6_noninitial_fragments_never_project_transport_ports() {
    let mut ipv4 = udp_ipv4();
    ipv4[7] = 1;
    let mut ethernet_v4 = vec![0; 12];
    ethernet_v4.extend([8, 0]);
    ethernet_v4.extend(ipv4);
    let capture = framed_network(&ethernet_v4);
    let mut reader = CaptureReader::new(&capture[..]).unwrap();
    let metadata = reader.next_packet().unwrap().unwrap().network();
    assert_eq!(metadata.ip.unwrap().protocol, Some(17));
    assert!(metadata.ip.unwrap().transport.is_none());
    assert_eq!(
        metadata.ip.unwrap().fragment,
        Some(Fragment {
            offset_bytes: 8,
            more: false,
        })
    );

    let mut ipv6 = [0; 40];
    ipv6[0] = 0x60;
    ipv6[5] = 16;
    ipv6[6] = 44;
    ipv6[8..24].copy_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    ipv6[24..40].copy_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    let mut ethernet_v6 = vec![0; 12];
    ethernet_v6.extend([0x86, 0xdd]);
    ethernet_v6.extend(ipv6);
    ethernet_v6.extend([17, 0, 0, 9, 0, 0, 0, 1]);
    ethernet_v6.extend(&udp_ipv4()[20..]);
    let capture = framed_network(&ethernet_v6);
    let mut reader = CaptureReader::new(&capture[..]).unwrap();
    let metadata = reader.next_packet().unwrap().unwrap().network();
    assert_eq!(metadata.ip.unwrap().protocol, Some(17));
    assert!(metadata.ip.unwrap().transport.is_none());
    assert_eq!(
        metadata.ip.unwrap().fragment,
        Some(Fragment {
            offset_bytes: 8,
            more: true,
        })
    );
}
