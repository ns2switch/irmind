#!/usr/bin/env python3
"""Encode the approved synthetic source rows as EVTX containers."""

import datetime
import json
from pathlib import Path

from generate_evtx_fixture import make


ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "docs/development/security-query-vectors/vectors.json"
OUTPUT = ROOT / "crates/testkit/fixtures/evtx-query"
BASE_TIME = datetime.datetime(2026, 11, 1, 12, tzinfo=datetime.timezone.utc)
NAMES = ("firewall", "different-provider", "task", "powershell", "interval-end")


def main():
    rows = json.loads(VECTORS.read_text(encoding="utf-8"))["evtx_source_rows"]
    OUTPUT.mkdir(parents=True, exist_ok=True)
    for name, row in zip(NAMES, rows, strict=True):
        event = row["fields"]["Event"]
        system = event["System"]
        time = datetime.datetime.fromisoformat(system["TimeCreated"]["#attributes"]["SystemTime"])
        elapsed = time - BASE_TIME
        ticks = (elapsed.days * 86400 + elapsed.seconds) * 10_000_000 + elapsed.microseconds * 10
        contents = make(
            system["Channel"], [system["EventID"]],
            provider=system["Provider"]["#attributes"]["Name"],
            fields=lambda _: list(event["EventData"].items()),
            tick_offset=ticks - 7,
        )
        (OUTPUT / f"{name}.evtx").write_bytes(contents)


if __name__ == "__main__":
    main()
