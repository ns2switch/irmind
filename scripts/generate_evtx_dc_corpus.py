#!/usr/bin/env python3
"""Generate a synthetic 40,000-event domain-controller corpus without captured data."""

import argparse
import csv
import json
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


class ProfileXml(SizedXml):
    def named_event_data(self, name):
        self.open("EventData", attributes=True)
        self.attribute("Name", name)
        self.data.append(0x02)

    def data_field(self, name, value):
        if name != "ResultCode" or not isinstance(value, int):
            return super().data_field(name, value)
        self.open("Data", attributes=True)
        self.attribute("Name", name)
        self.data.extend(b"\x02\x05\x08" + struct.pack("<I", value))
        self.end()


TASK_TEMPLATES = {
    106: "TaskRegisteredEvent", 140: "TaskUpdated", 141: "TaskDeleted",
    200: "ActionStart", 201: "ActionSuccess",
}


def real_channel_profile():
    """Only channel proportions come from the measurement. Event bodies are synthetic."""
    profile = Path(__file__).with_name("evtx_dc_profiles") / "real-channel-weights.tsv"
    fixtures = Path(__file__).resolve().parents[1] / "crates/testkit/fixtures/parser-evtx/proposed-v081/candidate-events.json"
    with profile.open(newline="", encoding="utf-8") as file:
        weights = [(row["channel"], int(row["basis_points"]))
                   for row in csv.DictReader(file, delimiter="\t")]
    assert sum(weight for _, weight in weights) == 10_000
    assert len({channel for channel, _ in weights}) == len(weights)
    fixtures_by_channel = {}
    for fixture in json.loads(fixtures.read_text(encoding="utf-8")):
        event = fixture["Event"]
        header = event["System"]
        channel = header["Channel"]
        provider = header["Provider"]["#attributes"]["Name"]
        fields = [(name, value) for name, value in event["EventData"].items()
                  if name != "#attributes"]
        fixtures_by_channel.setdefault(channel, {}).setdefault(header["EventID"], (provider, fields))
    standard = {channel: (provider, ids, fields) for channel, provider, ids, fields, _ in CHANNELS}
    fixtures_by_channel["System"][7045] = ("Service Control Manager", system(7045))
    for channel, weight in weights:
        assert weight > 0
        if channel in fixtures_by_channel:
            definitions = fixtures_by_channel[channel]
            provider = next(iter(definitions.values()))[0]
            assert all(p == provider for p, _ in definitions.values())
            fields = {event_id: values for event_id, (_, values) in definitions.items()}
            yield channel, provider, tuple(fields), fields.__getitem__, weight * 4
        elif channel in standard:
            provider, ids, fields = standard[channel]
            yield channel, provider, ids, fields, weight * 4
        else:
            yield channel, "IRMind-Synthetic", (1,), synthetic_channel_fields, weight * 4


def synthetic_channel_fields(_):
    return [("Message", "Synthetic channel record")]


def write_channel(output, mode, channel, provider, event_ids, fields, total, profile):
    count = (total + 19) // 20
    sample_ids = (event_ids * 20)[:20]
    header = bytearray(make(channel, sample_ids, provider=provider, fields=synthetic_channel_fields)[:HEADER_BYTES])
    struct.pack_into("<QQQ", header, 8, 0, count - 1, total + 1)
    struct.pack_into("<H", header, 42, count)
    struct.pack_into("<I", header, 120, int(mode != "clean"))
    checksum_header(header)
    if mode == "dirty-stale":
        struct.pack_into("<H", header, 42, 1)
    named_task = profile == 'dc-real' and provider == 'Microsoft-Windows-TaskScheduler'
    filename = channel.replace("/", "-") + ".evtx"
    with (output / filename).open("wb") as stream:
        stream.write(header)
        for index in range(count):
            offset = index * 20
            batch = sample_ids[:total - offset]
            chunk = bytearray(make(
                channel, batch, provider=provider, fields=fields, xml_builder=ProfileXml if named_task else SizedXml,
                event_data_name=TASK_TEMPLATES.get if named_task else None,
                first_record=offset + 1, tick_offset=index * 200,
            )[HEADER_BYTES:])
            if mode == "dirty-damaged":
                if channel == "Security" and index == count - 1:
                    chunk = chunk[:3456]
                if channel == "Directory Service" and index == count // 2:
                    chunk[600] ^= 1
            stream.write(chunk)


def generate(output, mode, profile="balanced"):
    output.mkdir(parents=True, exist_ok=True)
    channels = real_channel_profile() if profile == "dc-real" else (
        (channel, provider, ids, fields, chunks * 20)
        for channel, provider, ids, fields, chunks in CHANNELS
    )
    for channel, provider, event_ids, fields, total in channels:
        write_channel(output, mode, channel, provider, event_ids, fields, total, profile)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("mode", choices=("clean", "dirty", "dirty-stale", "dirty-damaged"))
    parser.add_argument("--profile", choices=("balanced", "dc-real"), default="balanced")
    args = parser.parse_args()
    if args.profile == "dc-real" and args.mode == "dirty-damaged":
        parser.error("dc-real supports clean, dirty and dirty-stale")
    generate(args.output, args.mode, args.profile)


if __name__ == "__main__":
    main()
