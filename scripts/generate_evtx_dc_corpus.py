#!/usr/bin/env python3
"""Generate a synthetic 40,000-event domain-controller corpus without captured data."""

import argparse
from pathlib import Path
import struct

from generate_evtx_fixture import make
from generate_evtx_mapping_fixture import security, sysmon
from generate_evtx_recovery_fixtures import HEADER_BYTES, SizedXml, checksum_header


def system(_):
    return [
        ("ServiceName", "SyntheticService"),
        ("ImagePath", r"C:\synthetic\service.exe"),
        ("AccountName", "LocalSystem"),
    ]


def sysmon_with_hash(event):
    fields = sysmon(event)
    return fields + [("Hashes", "SHA256=" + "a" * 64)] if event == 1 else fields


CHANNELS = (
    ("Security", "Microsoft-Windows-Security-Auditing",
     (4624, 4625, 4634, 4648, 4672, 4688, 4720, 4768, 4769, 4776), security, 500),
    ("System", "Service Control Manager", (7045, 7036), system, 300),
    ("Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-PowerShell", (4104,),
     lambda _: [("ScriptBlockText", "Write-Output synthetic")], 240),
    ("Microsoft-Windows-TaskScheduler/Operational", "Microsoft-Windows-TaskScheduler", (106, 200),
     lambda _: [("TaskName", r"\SyntheticTask"), ("UserContext", r"LAB\alice")], 240),
    ("Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-Sysmon",
     (1, 3, 11, 13), sysmon_with_hash, 300),
    ("Directory Service", "Microsoft-Windows-ActiveDirectory_DomainService", (1644, 2889),
     lambda _: [("ClientIP", "203.0.113.77"), ("User", r"LAB\alice")], 230),
    ("Microsoft-Windows-DNSServer/Analytical", "Microsoft-Windows-DNSServer", (256, 257, 258),
     lambda _: [("QNAME", "example.test"), ("QTYPE", "1"), ("Destination", "203.0.113.77")], 190),
)


def generate(output, mode):
    output.mkdir(parents=True, exist_ok=True)
    for channel, provider, event_ids, fields, count in CHANNELS:
        sample_ids = (event_ids * 20)[:20]
        header = bytearray(make(channel, sample_ids, provider=provider, fields=fields)[:HEADER_BYTES])
        struct.pack_into("<QQQ", header, 8, 0, count - 1, count * 20 + 1)
        struct.pack_into("<H", header, 42, count)
        struct.pack_into("<I", header, 120, int(mode != "clean"))
        checksum_header(header)
        if mode == "dirty-stale":
            struct.pack_into("<H", header, 42, 1)
        filename = channel.replace("/", "-") + ".evtx"
        with (output / filename).open("wb") as stream:
            stream.write(header)
            for index in range(count):
                chunk = bytearray(make(
                    channel, sample_ids, provider=provider, fields=fields, xml_builder=SizedXml,
                    first_record=index * 20 + 1, tick_offset=index * 200,
                )[HEADER_BYTES:])
                if mode == "dirty-damaged":
                    if channel == "Security" and index == count - 1:
                        chunk = chunk[:3456]
                    if channel == "Directory Service" and index == count // 2:
                        chunk[600] ^= 1
                stream.write(chunk)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("mode", choices=("clean", "dirty", "dirty-stale", "dirty-damaged"))
    args = parser.parse_args()
    generate(args.output, args.mode)


if __name__ == "__main__":
    main()
