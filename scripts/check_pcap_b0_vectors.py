#!/usr/bin/env python3
"""Check the B0 plain-capture vectors against the dependency-free B1 reader."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "docs/development/vectors/pcap-b0.json"
PACKAGE = "irmind-mod-parser-pcap"

HARNESS = """
use irmind_mod_parser_pcap::{ApplicationMetadata, CaptureError, CaptureLimit, CaptureReader, CaptureTime,
                            NetworkNotice, Transport};
use std::io::{self, Read};

struct Split<'a>(&'a [u8], usize);
impl Read for Split<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = buf.len().min(self.1);
        self.0.read(&mut buf[..count])
    }
}
"""


def packet_checks(row: dict) -> list[str]:
    checks = [
        "let packet = capture.next_packet().unwrap().unwrap();",
        "let projection = packet.projection();",
        "let network = projection.network;",
    ]
    for field in ("index", "offset", "section", "interface", "captured_length", "original_length"):
        checks.append(f"assert_eq!(packet.header.{field}, {row[field]});")
    timestamp = row["timestamp_ns"]
    observed = "None" if timestamp is None else f"Some({timestamp})"
    checks.append(f"assert_eq!(packet.header.time.unix_ns(), {observed});")
    regressed = str(row.get("notice") == "out-of-order").lower()
    checks.append(f"assert_eq!(packet.header.time_regressed, {regressed});")
    transport = row["transport"]
    if transport is None:
        checks.append("assert!(network.ip.and_then(|ip| ip.transport).is_none());")
    else:
        variant = {"udp": "Udp", "tcp": "Tcp"}[transport]
        checks.append(
            f"assert!(matches!(network.ip.unwrap().transport, Some(Transport::{variant} {{"
            f"source_port: {row['source_port']}, destination_port: {row['destination_port']}, .."
            " })));"
        )
        checks.append("assert_eq!(network.notice, None);")
    for address in ("source", "destination"):
        key = f"{address}_ip"
        if key in row:
            checks.append(
                f"assert_eq!(network.ip.unwrap().{address}.to_string(), {json.dumps(row[key])});"
            )
    if "vlan_ids" in row:
        slots = [f"Some({value})" for value in row["vlan_ids"]]
        slots.extend(["None"] * (2 - len(slots)))
        checks.append(f"assert_eq!(network.vlan_ids, [{', '.join(slots)}]);")
    if arp := row.get("arp"):
        checks.extend([
            "let arp = network.arp.unwrap();",
            f"assert_eq!(arp.operation.name(), {json.dumps(arp['operation'])});",
            "assert!(network.notice.is_none());",
        ])
        for role in ("sender", "target"):
            address = arp[f"{role}_ip"]
            mac = [int(byte, 16) for byte in arp[f"{role}_mac"].split(":")]
            checks.append(f"assert_eq!(arp.{role}_ip.to_string(), {json.dumps(address)});")
            checks.append(f"assert_eq!(arp.{role}_mac, {mac});")
        for field in ("probe", "gratuitous_reply"):
            checks.append(f"assert_eq!(arp.{field}, {str(arp[field]).lower()});")
    else:
        checks.append("assert!(network.arp.is_none());")
    match row.get("notice"):
        case "unsupported-ethertype":
            checks.extend([
                "assert_eq!(network.notice, Some(NetworkNotice::UnsupportedEtherType));",
                "assert!(network.ip.is_none());",
            ])
        case "arp-invalid-length":
            checks.append("assert_eq!(network.notice, Some(NetworkNotice::ArpInvalidLength));")
        case "arp-unsupported-hardware":
            checks.append("assert_eq!(network.notice, Some(NetworkNotice::ArpUnsupportedHardware));")
        case "extension-limit":
            checks.append("assert_eq!(network.notice, Some(NetworkNotice::ExtensionLimit));")
        case "invalid-timestamp":
            checks.append("assert!(matches!(packet.header.time, CaptureTime::Invalid { .. }));")
        case None | "out-of-order":
            pass
        case other:
            raise ValueError(f"unhandled notice {other}")
    if metadata := row.get("application"):
        match transport, metadata:
            case "udp", {"name": name, "type": record_type}:
                checks.extend([
                    "let Some(ApplicationMetadata::Dns(dns)) = projection.application "
                    'else { panic!("expected DNS"); };',
                    f"assert_eq!(dns.name, {json.dumps(name)});",
                    f"assert_eq!(dns.question_type, {record_type});",
                    "assert!(!dns.response);",
                ])
            case "tcp", {"sni": name, "alpn": alpn}:
                checks.extend([
                    "let Some(ApplicationMetadata::Tls(hello)) = projection.application "
                    'else { panic!("expected TLS ClientHello"); };',
                    f"assert_eq!(hello.sni, Some({json.dumps(name)}));",
                    f"assert_eq!(hello.alpn, {json.dumps(alpn)});",
                ])
            case "tcp", {"host": hostname, "method": method, "uri": uri}:
                checks.extend([
                    "let Some(ApplicationMetadata::Http(http)) = projection.application "
                    'else { panic!("expected HTTP request"); };',
                    f"assert_eq!(http.host, Some({json.dumps(hostname)}));",
                    f"assert_eq!(http.method, {json.dumps(method)});",
                    f"assert_eq!(http.uri, {json.dumps(uri)});",
                ])
            case _:
                raise ValueError(f"unhandled application metadata for {transport}")
    else:
        checks.append("assert!(projection.application.is_none());")
    return checks


def vector_test(vector: dict) -> str:
    name = vector["name"].replace("-", "_")
    assert re.fullmatch(r"[a-z][a-z0-9_]*", name), name
    data = bytes.fromhex(vector["bytes_hex"])
    assert hashlib.sha256(data).hexdigest() == vector["sha256"], name
    rows = vector["accepted_rows"]
    status = vector["status"]
    statements = ["let input = Split(data, chunk);"]
    if status == "invalid-header":
        statements.append(
            "assert!(matches!(CaptureReader::new(input), Err(CaptureError::InvalidHeader)));"
        )
    else:
        statements.append("let mut capture = CaptureReader::new(input).unwrap();")
        for row in rows:
            statements.extend(packet_checks(row))
        match status:
            case "complete" | "incomplete-tail":
                statements += [
                    "assert!(capture.next_packet().unwrap().is_none());",
                    f"assert_eq!(capture.stats().packets, {len(rows)});",
                    "assert_eq!(u8::from(capture.stats().incomplete_tail), "
                    f"{vector['rejected_records']});",
                ]
            case "invalid-framing":
                statements.append(
                    "assert!(matches!(capture.next_packet(), Err(CaptureError::InvalidFraming)));"
                )
            case "resource-limit":
                statements.append(
                    "assert!(matches!(capture.next_packet(), "
                    "Err(CaptureError::Limit(CaptureLimit::FrameLength))));"
                )
            case other:
                raise ValueError(f"unhandled status {other}")
    body = "\n".join(f"        {statement}" for statement in statements)
    return (
        f"#[test]\nfn {name}() {{\n    let data: &[u8] = &{list(data)};\n"
        f"    for chunk in [1, 2, 3, 5, 16, 8192] {{\n{body}\n    }}\n}}\n"
    )


def main() -> None:
    vectors = json.loads(VECTORS.read_text(encoding="utf-8"))["vectors"]
    # Gzip admission has its own B1 acceptance checks.
    plain_vectors = [vector for vector in vectors if not vector["name"].startswith("gzip-")]
    build = subprocess.check_output(
        ["cargo", "build", "--release", "--locked", "-p", PACKAGE, "--message-format=json"],
        cwd=ROOT, text=True, timeout=300,
    )
    library, = (
        filename
        for line in build.splitlines()
        if (event := json.loads(line)).get("reason") == "compiler-artifact"
        for filename in event["filenames"] if filename.endswith(".rlib")
    )
    with tempfile.TemporaryDirectory(prefix="irmind-pcap-vectors-") as directory:
        work = Path(directory)
        probe_source = work / "b0_vectors.rs"
        probe_source.write_text(
            HARNESS + "\n".join(vector_test(vector) for vector in plain_vectors),
            encoding="utf-8",
        )
        probe = work / ("b0_vectors.exe" if os.name == "nt" else "b0_vectors")
        subprocess.run(
            ["rustc", "--edition=2024", "--test", str(probe_source),
             "--extern", f"irmind_mod_parser_pcap={library}", "-o", str(probe)],
            cwd=ROOT, check=True, timeout=120,
        )
        subprocess.run([str(probe)], cwd=ROOT, check=True, timeout=120)


if __name__ == "__main__":
    main()
