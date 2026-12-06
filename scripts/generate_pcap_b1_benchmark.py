#!/usr/bin/env python3
"""Generate synthetic Ethernet PCAP records for the B1 disk benchmark."""

import argparse
import gzip
from contextlib import nullcontext
import json
from pathlib import Path
import struct


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bytes", type=int, required=True, help="minimum decoded size")
    parser.add_argument("--frame-bytes", type=int, required=True, help="0 for an empty snapshot")
    parser.add_argument("--gzip", action="store_true")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.frame_bytes != 0 and not 60 <= args.frame_bytes <= 1514:
        parser.error("frame size must be zero or between 60 and 1514 bytes")
    row_bytes = 16 + args.frame_bytes
    count = (args.bytes - 24 + row_bytes - 1) // row_bytes
    if not 1 <= count <= 10_000_000:
        parser.error("benchmark requires between one and ten million packets")

    ethernet = bytes.fromhex("0200000000020200000000010800")
    ipv4 = bytes.fromhex("4500001c0001000040118e99c0000201c6336402")
    udp = struct.pack(">HHHH", 12345, 5353, 8, 0)
    frame = (ethernet + ipv4 + udp)[:args.frame_bytes].ljust(args.frame_bytes, b"\x00")
    wire_bytes = max(60, args.frame_bytes)
    with args.output.open("xb") as output:
        context = (
            gzip.GzipFile(filename="", fileobj=output, mode="wb", mtime=0)
            if args.gzip else nullcontext(output)
        )
        with context as stream:
            stream.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 1514, 1))
            for start in range(0, count, 4096):
                batch = bytearray()
                for index in range(start, min(start + 4096, count)):
                    secs, micros = divmod(index, 1_000_000)
                    batch.extend(struct.pack("<IIII", 1_780_000_000 + secs, micros,
                                             args.frame_bytes, wire_bytes))
                    batch.extend(frame)
                stream.write(batch)
    print(json.dumps({"packets": count, "decoded_bytes": 24 + count * row_bytes,
                      "source_bytes": args.output.stat().st_size, "frame_bytes": args.frame_bytes,
                      "gzip": args.gzip}, sort_keys=True))


if __name__ == "__main__":
    main()
