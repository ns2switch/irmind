#!/usr/bin/env python3
"""Turn a pinned EvtxECmd map into unreviewed field-location notes."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

import yaml


COMMIT = "d1364c1e59cc124d24643106cae7615476946372"
UPSTREAM = "https://github.com/EricZimmerman/evtx"
MAP_FILE = re.compile(r"evtx/Maps/[^/]+\.map")


def read_map(repository, path):
    return subprocess.run(
        ["git", "-C", str(repository), "show", f"{COMMIT}:{path}"],
        check=True, stdout=subprocess.PIPE,
    ).stdout


def draft(path, raw):
    definition = yaml.safe_load(raw)
    channel = definition["Channel"]
    provider = definition["Provider"]
    event_id = definition["EventId"]
    if not isinstance(channel, str) or not channel:
        raise ValueError(f"{path}: invalid channel")
    if not isinstance(provider, str) or not provider:
        raise ValueError(f"{path}: invalid provider")
    if type(event_id) is not int or event_id < 0:
        raise ValueError(f"{path}: invalid EventID")
    locations = {"EventData": set(), "UserData": set()}
    other = set()
    for entry in definition.get("Maps") or []:
        for location in entry.get("Values") or []:
            selector = location["Value"]
            if not isinstance(selector, str):
                raise ValueError(f"{path}: invalid source selector")
            head = next(
                (name for name in locations if selector.startswith(f"/Event/{name}/")),
                None,
            )
            if head is None:
                other.add(selector)
            else:
                locations[head].add(selector)
    return {
        "format": "irmind-evtx-review-draft-v1",
        "reviewed": False,
        "channel": channel,
        "provider": provider,
        "event_id": event_id,
        "event_data": sorted(locations["EventData"]),
        "user_data": sorted(locations["UserData"]),
        "other_selectors": sorted(other),
        "source": f"{UPSTREAM}/blob/{COMMIT}/{path}",
        "source_author": definition.get("Author"),
        "source_license": "MIT",
        "ecs_destinations": None,
        "entity_roles": None,
        "category": None,
        "outcome": None,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path, help="Local EvtxECmd Git checkout")
    parser.add_argument("map", nargs="+", help="Path(s) under evtx/Maps at the pinned commit")
    args = parser.parse_args()
    for path in args.map:
        if not MAP_FILE.fullmatch(path):
            parser.error(f"not an EvtxECmd map path: {path}")
    try:
        records = [draft(path, read_map(args.checkout, path)) for path in sorted(set(args.map))]
    except (KeyError, TypeError, ValueError, subprocess.CalledProcessError, yaml.YAMLError) as exc:
        parser.exit(1, f"Could not convert the pinned maps: {exc}\n")
    json.dump(records, sys.stdout, ensure_ascii=False, indent=2)
    print()


if __name__ == "__main__":
    main()
