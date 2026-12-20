#!/usr/bin/env python3
"""Generate seeded CloudTrail deliveries and references from caller-supplied events."""

from datetime import datetime, timedelta, timezone
import gzip
import hashlib
from heapq import merge
from itertools import islice
import json
from pathlib import Path
from uuid import UUID

ACCOUNT = "111122223333"
START = datetime(2026, 1, 1, tzinfo=timezone.utc)
REGIONS = ("us-east-1", "eu-west-1", "us-west-2")


def stamp(time):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ")


class Trail:
    def __init__(self, rng):
        self.rng = rng
        self.events = []
        self.questions = []

    def event(self, minute, event, service, *, user, key=None, ip="192.0.2.19",
              region="us-east-1", error=None, request=None, response=None,
              data_event=False, read_only=False, bytes_out=None, append=True):
        identity = {
            "type": "IAMUser",
            "arn": f"arn:aws:iam::{ACCOUNT}:user/{user}",
            "accountId": ACCOUNT,
            "principalId": f"AIDASYNTHTEST{user.upper()}",
            "userName": user,
        }
        if key is not None:
            identity["accessKeyId"] = key
        eid = str(UUID(int=self.rng.getrandbits(128), version=4))
        payload = {
            "eventVersion": "1.11", "eventTime": stamp(START + timedelta(minutes=minute)),
            "eventSource": service + ".amazonaws.com", "eventName": event,
            "awsRegion": region, "sourceIPAddress": ip, "eventID": eid,
            "recipientAccountId": ACCOUNT, "userIdentity": identity,
            "userAgent": "synthetic-collector/1.0", "readOnly": read_only,
            "eventType": "AwsApiCall", "eventCategory": "Data" if data_event else "Management",
            "managementEvent": not data_event,
            "requestParameters": request, "responseElements": response,
        }
        if error is not None:
            payload["errorCode"] = error
        if bytes_out is not None:
            payload["additionalEventData"] = {"bytesTransferredOut": bytes_out}
        if not append:
            return payload
        self.events.append(payload)
        return eid

    def question(self, text, answer, witnesses, **filters):
        self.questions.append({
            "id": f"Q{len(self.questions) + 1}", "question": text,
            "answer": answer, "event_ids": witnesses, "reasonable_filter": filters,
        })

    def background(self, count):
        for i in range(count):
            minute = i * (2 * 24 * 60) / count
            yield self.event(
                minute,
                self.rng.choice(("DescribeInstances", "DescribeRegions", "DescribeVpcs")),
                "ec2", user="inventory-reader", region=self.rng.choice(REGIONS),
                ip="198.51.100.40", read_only=True, append=False,
            )

    def write(self, root, background=(), *, records_per_file=30):
        if records_per_file < 1:
            raise ValueError("records_per_file must be positive")
        data = root / "logs"
        data.mkdir(parents=True)
        def event_time(event):
            return event["eventTime"]

        rows_by_time = merge(sorted(self.events, key=event_time), background, key=event_time)
        witness_ids = {eid for question in self.questions for eid in question["event_ids"]}
        coordinates = {}
        cover = []
        groups = iter(lambda: list(islice(rows_by_time, records_per_file)), [])
        for group, rows in enumerate(groups):
            name = f"synthetic-delivery-{group:05}.json.gz"
            content = (json.dumps({"Records": rows}, sort_keys=True, separators=(",", ":")) + "\n").encode()
            archive = gzip.compress(content, compresslevel=6, mtime=0)
            (data / name).write_bytes(archive)
            digest = hashlib.sha256(archive).hexdigest()
            cover.append({"file": name, "sha256": digest, "rows": len(rows),
                          "first_event_time": rows[0]["eventTime"], "last_event_time": rows[-1]["eventTime"]})
            for ordinal, event in enumerate(rows):
                eid = event["eventID"]
                if eid in witness_ids:
                    coordinates[eid] = {"source_sha256": digest, "record_index": ordinal, "event_id": eid}
        for question in self.questions:
            question["coordinates"] = [coordinates[eid] for eid in question.pop("event_ids")]
            question["oracle_event_ids"] = [point["event_id"] for point in question["coordinates"]]
        references = {
            "scope": {"start_inclusive": stamp(START), "end_exclusive": stamp(START + timedelta(days=2)),
                      "covers_only": "generated deliveries", "files": cover},
            "questions": self.questions,
        }
        (root / "reference.json").write_text(json.dumps(references, sort_keys=True, indent=2)+"\n",
                                              encoding="utf-8")


def write_manifest(root):
    paths = sorted(path for path in root.rglob("*") if path.is_file() and path.name != "SHA256SUMS")
    (root / "SHA256SUMS").write_text(
        "".join(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(root)}\n" for path in paths),
        encoding="utf-8",
    )
