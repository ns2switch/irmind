#!/usr/bin/env python3
"""Generate synthetic CloudTrail deliveries for the volume benchmark."""

import argparse
import base64
import datetime as dt
import gzip
import json
import random
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

START = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
REGIONS = ("us-east-1", "eu-west-1", "us-west-2", "eu-central-1")
EVENTS = ("GetObject", "PutObject", "HeadObject", "GetObjectAcl")
# Approximate frequency, row-count range, and variable bytes per row.
SIZE_BANDS = (
    (150, 100, 350, 8),
    (500, 351, 900, 40),
    (850, 901, 1900, 54),
    (950, 1901, 3300, 71),
    (990, 3301, 4700, 84),
    (1000, 4701, 5000, 512),
)


def write_delivery(job):
    root, index = job
    rng = random.Random(830_000 + index)
    band = (index * 397) % 1000
    _, lower, upper, variable_bytes = next(item for item in SIZE_BANDS if band < item[0])
    count = rng.randint(lower, upper)
    day = START + dt.timedelta(days=index // 1000)
    stamp = day + dt.timedelta(seconds=(index % 1000) * 60)
    account = str(111122223333 + (index // 1000) % 4)
    region = REGIONS[(index // 100) % len(REGIONS)]
    bucket = f"synthetic-research-{index % 16}"
    identity = {
        "type": "AssumedRole",
        "accountId": account,
        "arn": f"arn:aws:sts::{account}:assumed-role/synthetic-collector/example-session",
        "principalId": "SYNTHETICROLE:example-session",
        "sessionContext": {
            "sessionIssuer": {
                "type": "Role",
                "arn": f"arn:aws:iam::{account}:role/synthetic-collector",
                "accountId": account,
                "userName": "synthetic-collector",
            },
            "attributes": {"mfaAuthenticated": "false", "creationDate": day.isoformat()},
        },
    }
    rows = bytearray(b'{"Records":[')
    for ordinal in range(count):
        instant = stamp + dt.timedelta(milliseconds=ordinal * 10)
        key = f"collections/example-project/derived/documents/delivery-{index}/object-{ordinal}"
        arn = f"arn:aws:s3:::{bucket}/{key}"
        request = rng.randbytes(12).hex()
        opaque = base64.b64encode(rng.randbytes(variable_bytes)).decode("ascii")
        record = {
            "eventVersion": "1.11",
            "eventTime": instant.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "eventSource": "s3.amazonaws.com",
            "eventName": EVENTS[(index + ordinal) % len(EVENTS)],
            "awsRegion": region,
            "sourceIPAddress": f"203.0.113.{1 + ordinal % 253}",
            "userAgent": "synthetic-test-sdk/1.0 api/s3 os/linux prompt/example-research",
            "userIdentity": identity,
            "recipientAccountId": account,
            "requestID": request,
            "eventID": f"00000000-0000-4000-8000-{index:06x}{ordinal:06x}",
            "eventType": "AwsApiCall",
            "eventCategory": "Data",
            "managementEvent": False,
            "readOnly": (index + ordinal) % len(EVENTS) != 1,
            "requestParameters": {"bucketName": bucket, "key": key, "Host": "s3.example.invalid"},
            "responseElements": {"x-amz-request-id": request, "x-amz-id-2": opaque},
            "additionalEventData": {
                "SignatureVersion": "SigV4",
                "AuthenticationMethod": "AuthHeader",
                "bytesTransferredIn": 0,
                "bytesTransferredOut": 8192 + ordinal * 16,
                "cipherSuite": "TLS_AES_256_GCM_SHA384",
                "x-amz-id-2": opaque,
            },
            "resources": [
                {"type": "AWS::S3::Object", "ARN": arn},
                {"type": "AWS::S3::Bucket", "ARN": f"arn:aws:s3:::{bucket}", "accountId": account},
            ],
            "tlsDetails": {
                "tlsVersion": "TLSv1.3",
                "cipherSuite": "TLS_AES_256_GCM_SHA384",
                "clientProvidedHostHeader": "s3.example.invalid",
            },
        }
        if ordinal:
            rows.extend(b",")
        rows.extend(json.dumps(record, separators=(",", ":")).encode())
    rows.extend(b"]}")
    data = gzip.compress(rows, compresslevel=3, mtime=0)
    folder = root / "AWSLogs" / account / "CloudTrail" / region / day.strftime("%Y/%m/%d")
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{account}_CloudTrail_{region}_{stamp:%Y%m%dT%H%MZ}_{index:07x}.json.gz").write_bytes(data)
    return len(data), len(rows), count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("count", type=int, choices=(100, 1000, 10000, 78000))
    args = parser.parse_args()
    if args.root.exists():
        parser.error("choose a new output directory")
    measured = []
    with ProcessPoolExecutor(max_workers=4) as pool:
        jobs = ((args.root, index) for index in range(args.count))
        for profile in pool.map(write_delivery, jobs, chunksize=16):
            measured.append(profile)
    compressed, decoded, records = zip(*measured)
    sizes = sorted(compressed)
    print(json.dumps({
        "files": args.count,
        "compressed_bytes": sum(compressed),
        "decoded_bytes": sum(decoded),
        "records": sum(records),
        "compressed_min": sizes[0],
        "compressed_p50": sizes[len(sizes) // 2],
        "compressed_p95": sizes[len(sizes) * 95 // 100],
        "compressed_max": sizes[-1],
        "records_min": min(records),
        "records_max": max(records),
    }, sort_keys=True))


if __name__ == "__main__":
    main()
