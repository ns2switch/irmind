"""Generate offline PCAP B0 contract vectors. No capture reader is implemented."""
from hashlib import sha256
import json
from pathlib import Path
import struct

DST = bytes.fromhex("020000000002")
SRC = bytes.fromhex("020000000001")

def pack(endian, fmt, *values):
    return struct.pack(endian + fmt, *values)

def ethernet_udp():
    ethernet = DST + SRC + bytes.fromhex("0800")
    src, dst = bytes((192, 0, 2, 1)), bytes((198, 51, 100, 2))
    ip = pack(">", "BBHHHBBH", 0x45, 0, 28, 1, 0, 64, 17, 0) + src + dst
    udp = pack(">", "HHHH", 12345, 53, 8, 0)
    return ethernet + ip + udp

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
              vector("pcap-bad-fraction",hdr+pcap_packet("<",pkt,fraction=1_000_000),"invalid-time"),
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
    vlan = pkt[:12] + bytes.fromhex("81000007880000080800") + pkt[14:]
    cooked_v1 = pack(">", "HHH", 0, 1, 6) + SRC + bytes(2) + pack(">", "H", 0x0800) + pkt[14:]
    cooked_v2 = pack(">", "HHIHBB", 0x0800, 0, 1, 1, 0, 6) + SRC + bytes(2) + pkt[14:]
    loop = pack(">", "I", 2) + pkt[14:]
    cases.extend(
        vector(name, pcap_header("<", False, link_type) + pcap_packet("<", content),
               "complete", [row(0, 24, 17_000_123_000, len(content), len(content))])
        for name, link_type, content in (
            ("pcap-double-vlan", 1, vlan),
            ("pcap-cooked-v1", 113, cooked_v1),
            ("pcap-cooked-v2", 276, cooked_v2),
            ("pcap-loopback-ipv4", 108, loop),
            ("pcap-raw-ipv4", 101, pkt[14:]),
        )
    )
    cases.append(vector("pcap-oversize-record", hdr + pack("<", "IIII", 17, 0, 2**31, 2**31),
                        "resource-limit"))
    return cases

if __name__=="__main__":
    path=Path(__file__).with_suffix(".json")
    path.write_text(json.dumps({"contract":"pcap-b0","vectors":vectors()},indent=2)+"\n")
