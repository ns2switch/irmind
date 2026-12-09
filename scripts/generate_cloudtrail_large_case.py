#!/usr/bin/env python3
"""Generate synthetic CloudTrail deliveries for the large-case release benchmark."""

import argparse
import base64
import datetime as dt
import gzip
import json
import random
import uuid
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("root", type=Path)
parser.add_argument("count", type=int, choices=(10000, 30000, 80000))
args = parser.parse_args()
root, count = args.root, args.count
if root.exists():
    parser.error("choose a new output directory")
rng = random.Random(802)
start = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
sizes = rows = 0
for i in range(count):
    day = start + dt.timedelta(days=i // 1000)
    date = day.strftime("%Y/%m/%d")
    region = ("us-east-1", "eu-west-1", "us-west-2", "eu-central-1")[(i // 100) % 4]
    account = f"{111122223333 + (i // 1000) % 4}"
    num = (10, 20, 32, 48, 64, 96, 128, 200, 320, 500)[(i % 997 >= 970) * 5 + i % 5]
    stamp = day + dt.timedelta(seconds=(i % 1000) * 60)
    records = []
    for j in range(num):
        when = stamp + dt.timedelta(milliseconds=j * 10)
        value = {
            "eventVersion": "1.08", "eventTime": when.isoformat().replace("+00:00", "Z"),
            "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "eventType": "AwsApiCall",
            "awsRegion": region, "recipientAccountId": account, "sourceIPAddress": f"203.0.113.{1 + j % 253}",
            "userIdentity": {"type": "IAMUser", "accountId": account, "userName": f"synthetic-{j % 9}"},
            "eventID": str(uuid.UUID(int=i * 1024 + j + 1)),
            "requestParameters": {"bucketName": "synthetic-bucket", "key": f"sample-{i}/{j}"},
            "readOnly": True
        }
        records.append(value)
    records[0]["additionalEventData"] = {"SyntheticPadding": base64.b64encode(rng.randbytes(4600 + (i % 13) ** 2 * 250)).decode()}
    data = gzip.compress(json.dumps({"Records": records}, separators=(",", ":")).encode(), compresslevel=3, mtime=0)
    entire = root / "AWSLogs" / account / "CloudTrail" / region / date
    entire.mkdir(parents=True, exist_ok=True)
    (entire / f"{account}_CloudTrail_{region}_{stamp:%Y%m%dT%H%MZ}_{i:07x}.json.gz").write_bytes(data)
    sizes += len(data)
    rows += num
    if (i + 1) % 10000 == 0 or i + 1 == count:
        print(f"generated={i+1} bytes={sizes} records={rows}", flush=True)
