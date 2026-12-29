"""Generate offline PCAP B0 contract vectors. No capture reader is implemented."""
from binascii import crc32
from hashlib import sha256
import json
from pathlib import Path
import struct

DST = bytes.fromhex("020000000002")
SRC = bytes.fromhex("020000000001")

def pack(endian, fmt, *values):
    return struct.pack(endian + fmt, *values)

def ethernet_udp(payload=b""):
    ethernet = DST + SRC + bytes.fromhex("0800")
    src, dst = bytes((192, 0, 2, 1)), bytes((198, 51, 100, 2))
    ip = pack(">", "BBHHHBBH", 0x45, 0, 28 + len(payload), 1, 0, 64, 17, 0) + src + dst
    udp = pack(">", "HHHH", 12345, 53, 8 + len(payload), 0)
    return ethernet + ip + udp + payload

def ethernet_tcp(destination_port, payload):
    ethernet = DST + SRC + bytes.fromhex("0800")
    src, dst = bytes((192, 0, 2, 1)), bytes((198, 51, 100, 2))
    ip = pack(">", "BBHHHBBH", 0x45, 0, 40 + len(payload), 1, 0, 64, 6, 0) + src + dst
    tcp = pack(">", "HHIIBBHHH", 12345, destination_port, 1, 1, 0x50, 0x18, 4096, 0, 0)
    return ethernet + ip + tcp + payload

def ipv6_extensions(count):
    host_a = bytes.fromhex("20010db8000000000000000000000001")
    host_b = bytes.fromhex("20010db8000000000000000000000002")
    header = pack(">", "IHBB", 0x60000000, 8 * (count + 1), 60, 64)
    extension = bytes((60, 0)) + bytes(6)
    last = bytes((17, 0)) + bytes(6)
    udp = pack(">", "HHHH", 12345, 53, 8, 0)
    return DST + SRC + bytes.fromhex("86dd") + header + host_a + host_b + extension * (count - 1) + last + udp

def tls_client_hello():
    hostname, protocol = b"a.example.test", b"h2"
    server_name = b"\0" + pack(">", "H", len(hostname)) + hostname
    sni = pack(">", "H", len(server_name)) + server_name
    alpn_name = bytes((len(protocol),)) + protocol
    alpn = pack(">", "H", len(alpn_name)) + alpn_name
    extensions = pack(">", "HH", 0, len(sni)) + sni + pack(">", "HH", 16, len(alpn)) + alpn
    hello = bytes.fromhex("0303") + bytes(32) + bytes.fromhex("00000213010100")
    hello += pack(">", "H", len(extensions)) + extensions
    handshake = bytes((1,)) + len(hello).to_bytes(3, "big") + hello
    return bytes.fromhex("160303") + pack(">", "H", len(handshake)) + handshake

def gzip_member(data):
    # One stored deflate block and deterministic metadata, independent of zlib.
    assert len(data) < 65536
    return (bytes.fromhex("1f8b08000000000000ff01")
            + pack("<", "HH", len(data), len(data) ^ 0xffff)
            + data + pack("<", "II", crc32(data), len(data)))

def pcap_header(endian, nanos, link=1):
    return pack(endian, "IHHIIII", 0xA1B23C4D if nanos else 0xA1B2C3D4,
                2, 4, 0, 0, 65_535, link)

def pcap_packet(endian, data, seconds=17, fraction=123, wire_length=None):
    original = len(data) if wire_length is None else wire_length
    return pack(endian, "IIII", seconds, fraction, len(data), original) + data

def pad(data):
    return data + bytes((-len(data)) % 4)

def block(endian, kind, body):
    size = 12 + len(body)
    assert size % 4 == 0
    return pack(endian, "II", kind, size) + body + pack(endian, "I", size)

def section(endian):
    return block(endian, 0x0A0D0D0A,
                 pack(endian, "IHHq", 0x1A2B3C4D, 1, 0, -1))

def interface(endian, link=1, snaplen=65535, resolution=None, offset=None):
    body = pack(endian, "HHI", link, 0, snaplen)
    if resolution is not None:
        body += pack(endian, "HH", 9, 1) + pad(bytes((resolution,)))
    if offset is not None:
        body += pack(endian, "HHq", 14, 8, offset)
    if resolution is not None or offset is not None:
        body += pack(endian, "HH", 0, 0)
    return block(endian, 1, body)

def enhanced(endian, data, interface_id=0, ticks=2_000_003):
    return block(endian, 6, pack(endian, "IIIII", interface_id, ticks >> 32,
                        ticks & 0xFFFFFFFF, len(data), len(data)) + pad(data))

def simple(endian, data, original_length):
    return block(endian, 3, pack(endian, "I", original_length) + pad(data))

def row(index, offset, timestamp_ns, captured, original, *,
        transport="udp", interface_id=0, section_id=0):
    output = dict(index=index, offset=offset, timestamp_ns=timestamp_ns,
                  captured_length=captured, original_length=original,
                  section=section_id, interface=interface_id, transport=transport)
    if transport == "udp":
        output.update(source_ip="192.0.2.1", destination_ip="198.51.100.2",
                      source_port=12345, destination_port=53)
    return output

def vector(name, content, status, rows=None, rejected=0):
    return dict(name=name, bytes_hex=content.hex(), sha256=sha256(content).hexdigest(),
                status=status, accepted_rows=rows or [], rejected_records=rejected)

def arp_vectors():
    zero_ipv4 = bytes(4)
    sender_ipv4, target_ipv4 = bytes((192, 0, 2, 1)), bytes((198, 51, 100, 2))
    broadcast = bytes((255,)) * 6
    unspecified_mac = bytes(6)
    for name, operation, sender_ip, target_ip, target_mac, ethernet_dst, hardware, hlen, notice in (
        ("request", 1, sender_ipv4, target_ipv4, unspecified_mac, broadcast, 1, 6, None),
        ("reply", 2, sender_ipv4, target_ipv4, DST, DST, 1, 6, None),
        ("gratuitous-reply", 2, sender_ipv4, sender_ipv4, unspecified_mac, broadcast, 1, 6, None),
        ("probe", 1, zero_ipv4, target_ipv4, unspecified_mac, broadcast, 1, 6, None),
        ("invalid-length", 1, sender_ipv4, target_ipv4, unspecified_mac, broadcast, 1, 5,
         "arp-invalid-length"),
        ("non-ethernet-hardware", 1, sender_ipv4, target_ipv4, unspecified_mac, broadcast, 6, 6,
         "arp-unsupported-hardware"),
    ):
        header = pack(">", "HHBBH", hardware, 0x0800, hlen, 4, operation)
        arp = header + SRC + sender_ip + target_mac + target_ip
        packet = ethernet_dst + SRC + bytes.fromhex("0806") + arp
        view = row(0, 24, 17_000_123_000, len(packet), len(packet), transport=None)
        if notice is not None:
            view["notice"] = notice
        else:
            view["arp"] = {
                "operation": "request" if operation == 1 else "reply",
                "sender_ip": ".".join(str(octet) for octet in sender_ip),
                "sender_mac": SRC.hex(":"),
                "target_ip": ".".join(str(octet) for octet in target_ip),
                "target_mac": target_mac.hex(":"),
                "probe": name == "probe",
                "gratuitous_reply": name == "gratuitous-reply",
            }
        yield vector(f"pcap-arp-{name}", pcap_header("<",False)+pcap_packet("<",packet),
                     "complete", [view])


def vectors():
    pkt = ethernet_udp()
    cases=[]
    for endian, tag in [("<", "little"), (">", "big")]:
        for nanos in (False, True):
            hdr, rec = pcap_header(endian, nanos), pcap_packet(endian, pkt)
            cases.append(vector("pcap-" + tag + ("-ns" if nanos else "-us"), hdr+rec,
                                "complete", [row(0, 24, 17_000_000_000+(123 if nanos else 123_000), 42, 42)]))
    hdr=pcap_header("<",False)
    first=pcap_packet("<",pkt)
    second=pcap_packet("<",pkt,seconds=18)
    expected=[row(0,24,17_000_123_000,42,42)]
    cases += [vector("clean-empty-pcap",hdr,"complete"),
              vector("pcap-cut-record-header",hdr+first+second[:9],"incomplete-tail",expected,1),
              vector("pcap-cut-packet",hdr+first+second[:-1],"incomplete-tail",expected,1),
              vector("pcap-cut-global-header",hdr[:13],"invalid-header"),
              vector("pcap-length-exceeds-wire",hdr+pcap_packet("<",pkt,wire_length=12),"invalid-framing"),
              vector("pcap-bad-fraction",hdr+pcap_packet("<",pkt,fraction=1_000_000),"complete",
                     [dict(row(0,24,None,42,42), notice="invalid-timestamp")]),
              vector("pcap-unknown-link",pcap_header("<",False,65000)+first,"complete",
                     [row(0,24,17_000_123_000,42,42,transport=None)]),
              vector("pcap-captured-short-snapshot",hdr+pcap_packet("<",pkt[:30],wire_length=42),"complete",
                     [row(0,24,17_000_123_000,30,42,transport=None)])]
    start=section("<")+interface("<")+interface("<", resolution=0x8A, offset=-1)
    framed=enhanced("<",pkt,1,1536)
    exp=[row(0,len(start),500_000_000,42,42,interface_id=1)]
    reset=section(">")+interface(">",snaplen=32)
    trimmed=simple(">",pkt[:32],42)
    assert len(pkt)==42
    cases += [
        vector("pcapng-binary-resolution-and-section-reset",start+framed+reset+trimmed,
               "complete",exp+[row(1,len(start)+len(framed)+len(reset),None,32,42,transport=None,section_id=1)]),
        vector("pcapng-cut-final-block",start+framed+enhanced("<",pkt)[:-3],"incomplete-tail",exp,1),
        vector("pcapng-suspect-trailer",start+framed[:-4]+pack("<","I",999),"invalid-framing"),
        vector("pcapng-unknown-interface",start+enhanced("<",pkt,99),"invalid-framing"),
        vector("pcapng-section-with-no-interface",section("<")+enhanced("<",pkt),"invalid-framing"),
        vector("pcapng-cut-section",section("<")[:13],"invalid-header"),
        vector("pcapng-skipped-control-block",start+block("<",10,pack("<","II",0,0))+framed,
               "complete",[row(0,len(start)+20,500_000_000,42,42,interface_id=1)]),
    ]
    for name, outer_tpid, inner_tpid, supported in (
        ("pcap-double-vlan", 0x88A8, 0x8100, True),
        ("pcap-double-vlan-8100", 0x8100, 0x8100, True),
        ("pcap-double-vlan-9100", 0x9100, 0x8100, True),
        ("pcap-double-vlan-unsupported-ethertype", 0x8100, 0x8800, False),
    ):
        tags = pack(">", "HHHHH", outer_tpid, 7, inner_tpid, 8, 0x0800)
        vlan = pkt[:12] + tags + pkt[14:]
        view = row(0, 24, 17_000_123_000, len(vlan), len(vlan),
                   transport="udp" if supported else None)
        view["vlan_ids"] = [7, 8] if supported else [7]
        if not supported:
            view["notice"] = "unsupported-ethertype"
        cases.append(vector(name, hdr + pcap_packet("<", vlan), "complete", [view]))
    cooked_v1 = pack(">", "HHH", 0, 1, 6) + SRC + bytes(2) + pack(">", "H", 0x0800) + pkt[14:]
    cooked_v2 = pack(">", "HHIHBB", 0x0800, 0, 1, 1, 0, 6) + SRC + bytes(2) + pkt[14:]
    loop = pack(">", "I", 2) + pkt[14:]
    cases.extend(
        vector(name, pcap_header("<", False, link_type) + pcap_packet("<", content),
               "complete", [row(0, 24, 17_000_123_000, len(content), len(content))])
        for name, link_type, content in (
            ("pcap-cooked-v1", 113, cooked_v1),
            ("pcap-cooked-v2", 276, cooked_v2),
            ("pcap-loopback-ipv4", 108, loop),
            ("pcap-raw-ipv4", 101, pkt[14:]),
        )
    )
    cases.append(vector("pcap-oversize-record", hdr + pack("<", "IIII", 17, 0, 2**31, 2**31),
                        "resource-limit"))
    dns_question = b"\x01a\x07example\x04test\x00" + pack(">", "HH", 1, 1)
    dns_header = pack(">", "HHHHHH", 7, 0x0100, 1, 0, 0, 0)
    dns_packet = ethernet_udp(dns_header + dns_question)
    tls_packet = ethernet_tcp(443, tls_client_hello())
    http_packet = ethernet_tcp(80, b"GET /synthetic HTTP/1.1\r\nHost: a.example.test\r\n\r\n")
    for name, packet, transport, metadata in (
        ("dns-single-query", dns_packet, "udp", {"name": "a.example.test", "type": 1}),
        ("tls-single-client-hello", tls_packet, "tcp", {"sni": "a.example.test", "alpn": ["h2"]}),
        ("http-single-request", http_packet, "tcp", {"host": "a.example.test", "method": "GET", "uri": "/synthetic"}),
    ):
        view = row(0,24,17_000_123_000,len(packet),len(packet),transport=transport)
        view["application"] = metadata
        if transport == "tcp":
            view.update(source_port=12345, source_ip="192.0.2.1", destination_ip="198.51.100.2",
                        destination_port=443 if name.startswith("tls") else 80)
        cases.append(vector(name,hdr+pcap_packet("<",packet),"complete",[view]))
    for count in (2,9):
        ip6=ipv6_extensions(count)
        view=row(0,24,17_000_123_000,len(ip6),len(ip6),transport="udp" if count==2 else None)
        view.update(source_ip="2001:db8::1",destination_ip="2001:db8::2")
        if count==9:
            view["notice"]="extension-limit"
        cases.append(vector(f"ipv6-extension-count-{count}",hdr+pcap_packet("<",ip6),"complete",[view]))
    gzip_view = dict(expected[0], offset=None, decoded_offset=24)
    gzip_bytes = gzip_member(hdr) + gzip_member(first)
    cases.extend([
        vector("gzip-two-members",gzip_bytes,"complete",[gzip_view]),
        vector("gzip-truncated-trailer",gzip_bytes[:-3],"invalid-compression"),
        vector("pcap-out-of-order-time",hdr+second+first,"complete",
               [row(0,24,18_000_123_000,42,42),
                dict(row(1,24+len(second),17_000_123_000,42,42),notice="out-of-order")]),
    ])
    cases.extend(arp_vectors())
    return cases

if __name__=="__main__":
    path=Path(__file__).with_suffix(".json")
    path.write_text(json.dumps({"contract":"pcap-b0","vectors":vectors()},indent=2)+"\n")
