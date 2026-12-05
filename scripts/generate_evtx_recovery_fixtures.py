#!/usr/bin/env python3
"""Generate bounded synthetic EVTX recovery seeds."""

import argparse
from pathlib import Path
import struct
import zlib

from generate_evtx_fixture import Xml, make
from generate_evtx_mapping_fixture import security

ROOT = Path(__file__).resolve().parents[1]
HEADER_BYTES = 4096
CHUNK_BYTES = 65_536


class SizedXml(Xml):
    """Include element and attribute lengths checked by reference readers."""

    def __init__(self, base):
        super().__init__(base)
        self.elements = []

    def open(self, name, attributes=False):
        self.data.append(0x41 if attributes else 0x01)
        self.elements.append(len(self.data))
        self.data.extend(bytes(4))
        self.name(name)

    def start(self, name):
        self.open(name)
        self.data.append(0x02)

    def value(self, value):
        encoded = str(value).encode("utf-16le")
        self.data.extend(b"\x05\x01" + struct.pack("<H", len(encoded) // 2) + encoded)

    def text(self, name, value):
        self.start(name)
        self.value(value)
        self.end()

    def attribute(self, name, value):
        start = len(self.data)
        self.data.extend(b"\x00\x00\x00\x00\x06")
        self.name(name)
        self.value(value)
        struct.pack_into("<I", self.data, start, len(self.data) - start - 4)

    def data_field(self, name, value):
        self.open("Data", attributes=True)
        self.attribute("Name", name)
        self.data.append(0x02)
        self.value(value)
        self.end()

    def provider(self, name):
        self.open("Provider", attributes=True)
        self.attribute("Name", name)
        self.close(0x03)

    def end(self):
        self.close(0x04)

    def close(self, token):
        self.data.append(token)
        start = self.elements.pop()
        struct.pack_into("<I", self.data, start, len(self.data) - start - 4)


def checksum_chunk(chunk):
    free = struct.unpack_from("<I", chunk, 48)[0]
    struct.pack_into("<I", chunk, 52, zlib.crc32(chunk[512:free]))
    struct.pack_into("<I", chunk, 124, zlib.crc32(chunk[:120] + chunk[128:512]))


def checksum_header(header):
    struct.pack_into("<I", header, 124, zlib.crc32(header[:120]))


def generate():
    sample = make(
        "Security",
        [4624, 4688],
        provider="Microsoft-Windows-Security-Auditing",
        fields=security,
        xml_builder=SizedXml,
    )
    header = bytearray(sample[:HEADER_BYTES])
    original = sample[HEADER_BYTES:]
    dirty = bytearray(header)
    struct.pack_into("<I", dirty, 120, 1)
    stale = bytearray(dirty)
    struct.pack_into("<H", stale, 42, 0)
    struct.pack_into("<Q", stale, 24, 1)

    second = bytearray(original)
    struct.pack_into("<QQQQ", second, 8, 3, 4, 3, 4)
    offset = 512
    for record_id in (3, 4):
        size, _, timestamp = struct.unpack_from("<IQQ", second, offset + 4)
        struct.pack_into("<QQ", second, offset + 8, record_id, timestamp + 20)
        offset += size
    checksum_chunk(second)

    corrupt = bytearray(second)
    corrupt[600] ^= 1
    truncated_record = bytearray(original)
    last_record = struct.unpack_from("<I", truncated_record, 44)[0]
    struct.pack_into("<I", truncated_record, last_record + 4, CHUNK_BYTES)
    checksum_chunk(truncated_record)
    circular = bytearray(dirty)
    struct.pack_into("<I", circular, 120, 3)
    struct.pack_into("<H", circular, 42, 2)
    checksum_header(circular)
    empty_header = bytearray(header)
    struct.pack_into("<Q", empty_header, 24, 1)
    checksum_header(empty_header)
    empty_chunk = bytearray(CHUNK_BYTES)
    empty_chunk[:8] = b"ElfChnk\x00"
    struct.pack_into("<III", empty_chunk, 40, 128, 512, 512)
    checksum_chunk(empty_chunk)
    return {
        "empty-allocated.evtx": empty_header + empty_chunk,
        "empty-unallocated.evtx": empty_header + bytes(CHUNK_BYTES),
        "dirty-stale-header.evtx": stale + original + second,
        "dirty-corrupt-chunk.evtx": dirty + corrupt + original,
        "dirty-truncated-tail.evtx": dirty + original + second[:1234],
        "dirty-truncated-record.evtx": dirty + truncated_record,
        "dirty-circular.evtx": circular + second + original,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "helpers/evtx/fuzz/seeds/recovery")
    output = parser.parse_args().output
    output.mkdir(parents=True, exist_ok=True)
    for filename, data in generate().items():
        (output / filename).write_bytes(data)


if __name__ == "__main__":
    main()
