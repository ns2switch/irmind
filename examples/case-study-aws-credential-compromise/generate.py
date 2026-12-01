#!/usr/bin/env python3
"""Generate the fictional Velunara Quays Analytics collection without AWS or a network."""

# SPDX-License-Identifier: MIT OR Apache-2.0

import argparse
import gzip
import hashlib
import ipaddress
import json
import uuid
from datetime import datetime, timedelta, timezone
from io import BytesIO
from pathlib import Path


ACCOUNT = "111122223333"
REGION = "us-east-1"
COMPANY = "Velunara Quays Analytics (fictional lab)"
START = datetime(2026, 11, 26, 8, tzinfo=timezone.utc)
END = START + timedelta(hours=48)
TRAIL = "velunara-fictional-trail"
LOG_BUCKET = "velunara-fictional-trail-delivery"
CUSTOMER_BUCKET = "velunara-fictional-customer-exports"
ATTACK_IP = "203.0.113.42"
CI_KEY = "AKIAEXAMPLECIKEY0001"
PERSISTENCE_KEY = "AKIAEXAMPLELABKEY002"
ADMIN_POLICY = f"arn:aws:iam::{ACCOUNT}:policy/VelunaraLabAdministrator"
ROOT = Path(__file__).resolve().parent


def iso(value):
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def json_bytes(value):
    return (json.dumps(value, indent=2, ensure_ascii=True) + "\n").encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def synthetic_id(label):
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{label}.velunara-lab.example.com"))


def identity(name, key):
    return {
        "type": "IAMUser",
        "principalId": "AIDAEXAMPLE" + sha(name.encode())[:9].upper(),
        "arn": f"arn:aws:iam::{ACCOUNT}:user/{name}",
        "accountId": ACCOUNT,
        "accessKeyId": key,
        "userName": name,
    }


def api(when, service, action, ip, actor, key, *, read=True, params=None,
        result=None, extra=None, error=None, label=""):
    stamp = iso(when)
    seed = f"{stamp}-{action}-{actor}-{label}"
    record = {
        "eventVersion": "1.09",
        "userIdentity": identity(actor, key),
        "eventTime": stamp,
        "eventSource": f"{service}.amazonaws.com",
        "eventName": action,
        "awsRegion": REGION,
        "sourceIPAddress": ip,
        "userAgent": "velunara-example-automation/1.0" if ip != ATTACK_IP else "example-cli/1.0",
        "requestParameters": params,
        "responseElements": result,
        "requestID": synthetic_id(f"request-{seed}"),
        "eventID": synthetic_id(f"event-{seed}"),
        "readOnly": read,
        "eventType": "AwsApiCall",
        "managementEvent": True,
        "recipientAccountId": ACCOUNT,
        "eventCategory": "Management",
    }
    if extra is not None:
        record["additionalEventData"] = extra
    if error is not None:
        record["errorCode"], record["errorMessage"] = error
    return record


def object_read(when, actor, key, ip, bucket, name, transferred):
    record = api(when, "s3", "GetObject", ip, actor, key,
                 params={"bucketName": bucket, "key": name}, label=name,
                 extra={"bytesTransferredIn": 0, "bytesTransferredOut": transferred})
    record.update(managementEvent=False, eventCategory="Data")
    record["resources"] = [
        {"type": "AWS::S3::Bucket", "ARN": f"arn:aws:s3:::{bucket}", "accountId": ACCOUNT},
        {"type": "AWS::S3::Object", "ARN": f"arn:aws:s3:::{bucket}/{name}"},
    ]
    return record


def management_events():
    events = []
    for hour in range(48):
        t = START + timedelta(hours=hour)
        events.extend([
            api(t + timedelta(minutes=2), "sts", "GetCallerIdentity", "192.0.2.18", "ci-build", CI_KEY),
            api(t + timedelta(minutes=7), "s3", "ListBuckets", "192.0.2.18", "ci-build", CI_KEY),
            api(t + timedelta(minutes=18), "iam", "ListUsers", "198.51.100.21", "inventory-reader",
                "AKIAEXAMPLEAUDIT0003"),
        ])

    def attacker(hours, minutes, service, action, **fields):
        return api(START + timedelta(hours=hours, minutes=minutes), service, action,
                   ATTACK_IP, "ci-build", CI_KEY, **fields)

    target = {"userName": "lab-ops-sync"}
    events.extend([
        attacker(0, 19, "sts", "GetCallerIdentity"),
        attacker(0, 20, "s3", "ListBuckets"),
        attacker(0, 21, "iam", "ListUsers"),
        attacker(1, 4, "iam", "CreateAccessKey", read=False, params={"userName": "ci-build"},
                 result={"accessKey": {"userName": "ci-build", "accessKeyId": "AKIAEXAMPLECIKEY0004",
                                       "status": "Active"}}),
        attacker(1, 8, "iam", "CreateUser", read=False, params=target,
                 result={"user": {"userName": "lab-ops-sync", "path": "/",
                                  "arn": f"arn:aws:iam::{ACCOUNT}:user/lab-ops-sync"}}),
        attacker(1, 9, "iam", "AttachUserPolicy", read=False,
                 params={**target, "policyArn": ADMIN_POLICY}),
        attacker(1, 11, "iam", "CreateAccessKey", read=False, params=target,
                 result={"accessKey": {**target, "accessKeyId": PERSISTENCE_KEY, "status": "Active"}}),
        attacker(4, 37, "cloudtrail", "StopLogging", read=False,
                 params={"name": f"arn:aws:cloudtrail:{REGION}:{ACCOUNT}:trail/{TRAIL}"},
                 error=("AccessDenied", "User is not authorized to perform cloudtrail:StopLogging "
                                        "with an explicit deny in a service control policy")),
    ])
    return events


def data_events():
    events = []
    for hour in range(0, 48, 2):
        t = START + timedelta(hours=hour, minutes=33)
        events.extend([
            object_read(t, "export-verifier", "AKIAEXAMPLEEXPORT005", "198.51.100.27", CUSTOMER_BUCKET,
                        f"health/probe-{hour:02}.json", 256),
            object_read(t + timedelta(minutes=1), "ci-build", CI_KEY, "192.0.2.18",
                        "velunara-fictional-ci-cache", f"jobs/{hour:02}/index.json", 4_096),
        ])

    burst = START + timedelta(hours=31, minutes=12)
    for part in range(64):
        events.append(object_read(burst + timedelta(seconds=part * 19), "lab-ops-sync", PERSISTENCE_KEY,
                                  ATTACK_IP, CUSTOMER_BUCKET, f"exports/customers/part-{part:03}.parquet",
                                  1_048_576 + part * 1_024))
    return events


def guardduty():
    first = START + timedelta(hours=31, minutes=12)
    last = first + timedelta(seconds=63 * 19)
    created = START + timedelta(hours=47, minutes=45)
    finding = synthetic_id("guardduty-finding").replace("-", "")
    detector = synthetic_id("guardduty-detector").replace("-", "")
    return {"Findings": [{
        "AccountId": ACCOUNT,
        "Arn": f"arn:aws:guardduty:{REGION}:{ACCOUNT}:detector/{detector}/finding/{finding}",
        "CreatedAt": iso(created),
        "UpdatedAt": iso(created),
        "Description": "Synthetic lab alert for unusually many GetObject calls by lab-ops-sync.",
        "Id": finding,
        "Partition": "aws",
        "Region": REGION,
        "Resource": {
            "ResourceType": "S3Bucket",
            "AccessKeyDetails": {"AccessKeyId": PERSISTENCE_KEY, "UserName": "lab-ops-sync",
                                 "PrincipalId": identity("lab-ops-sync", PERSISTENCE_KEY)["principalId"],
                                 "UserType": "IAMUser"},
            "S3BucketDetails": [{"Name": CUSTOMER_BUCKET, "Arn": f"arn:aws:s3:::{CUSTOMER_BUCKET}",
                                  "Type": "Destination"}],
        },
        "SchemaVersion": "2.0",
        "Service": {
            "ServiceName": "guardduty",
            "DetectorId": detector,
            "EventFirstSeen": iso(first),
            "EventLastSeen": iso(last),
            "Count": 64,
            "Archived": False,
            "ResourceRole": "TARGET",
            "Action": {"ActionType": "AWS_API_CALL", "AwsApiCallAction": {
                "Api": "GetObject", "ServiceName": "s3.amazonaws.com", "CallerType": "Remote IP",
                "RemoteIpDetails": {"IpAddressV4": ATTACK_IP},
            }},
        },
        "Severity": 8.0,
        "Title": "Synthetic unusual S3 reads by lab-ops-sync",
        "Type": "Exfiltration:S3/AnomalousBehavior",
    }]}


def log_key(delivery, partition):
    name = f"{ACCOUNT}_CloudTrail_{REGION}_{delivery:%Y%m%dT%H%MZ}_{partition:0>16}.json.gz"
    return f"AWSLogs/{ACCOUNT}/CloudTrail/{REGION}/{delivery:%Y/%m/%d}/{name}"


def gzip_bytes(raw):
    stream = BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=stream, compresslevel=9, mtime=0) as compressed:
        compressed.write(raw)
    return stream.getvalue()


def generate():
    files = {}
    manifest_refs = []
    for partition, events in (("LABMANAGEMENT", management_events()), ("LABDATAEVENTS", data_events())):
        for offset in range(0, 48, 8):
            start = START + timedelta(hours=offset)
            stop = start + timedelta(hours=8)
            ordered = sorted((event for event in events if iso(start) <= event["eventTime"] < iso(stop)),
                             key=lambda event: (event["eventTime"], event["eventID"]))
            key = log_key(stop, partition)
            raw = json_bytes({"Records": ordered})
            files[key] = gzip_bytes(raw)
            manifest_refs.append({"s3Bucket": LOG_BUCKET, "s3Object": key, "hashValue": sha(raw),
                                  "hashAlgorithm": "SHA-256", "oldestEventTime": ordered[0]["eventTime"],
                                  "newestEventTime": ordered[-1]["eventTime"]})
            if offset in (0, 8, 16) and partition == "LABMANAGEMENT":
                digest = sha(files[key])
                # One wrong declared digest; the source file remains valid CloudTrail gzip.
                if offset == 8:
                    digest = ("0" if digest[0] != "0" else "1") + digest[1:]
                files[f"{key}.sha256"] = f"{digest}  {Path(key).name}\n".encode()

    delivery = START + timedelta(hours=8)
    end = delivery + timedelta(minutes=30)
    first_delivery = [r for r in manifest_refs if f"_{delivery:%Y%m%dT%H%MZ}_" in r["s3Object"]]
    digest_key = (f"AWSLogs/{ACCOUNT}/CloudTrail-Digest/{REGION}/{end:%Y/%m/%d}/"
                  f"{ACCOUNT}_CloudTrail-Digest_{REGION}_{TRAIL}_{REGION}_digest_{end:%Y%m%dT%H%M%SZ}.json.gz")
    files[digest_key] = gzip_bytes(json_bytes({
        "awsAccountId": ACCOUNT, "digestStartTime": iso(end - timedelta(hours=1)),
        "digestEndTime": iso(end), "digestS3Bucket": LOG_BUCKET, "digestS3Object": digest_key,
        "digestPublicKeyFingerprint": "0" * 32, "digestSignatureAlgorithm": "SHA256withRSA",
        "oldestEventTime": min(r["oldestEventTime"] for r in first_delivery),
        "newestEventTime": max(r["newestEventTime"] for r in first_delivery),
        "logFiles": first_delivery,
    }))
    files["GuardDuty/findings.json"] = json_bytes(guardduty())
    return files


def validate(files):
    ranges = [ipaddress.ip_network(cidr) for cidr in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
    events = [event for key, payload in files.items() if "/CloudTrail/" in key and key.endswith(".gz")
              for event in json.loads(gzip.decompress(payload))["Records"]]
    assert len(events) == 264 and len({event["eventID"] for event in events}) == len(events)
    assert all(iso(START) <= event["eventTime"] < iso(END) for event in events)
    assert all(any(ipaddress.ip_address(event["sourceIPAddress"]) in r for r in ranges) for event in events)
    assert all(event["recipientAccountId"] == ACCOUNT for event in events)
    assert sum(event["eventName"] == "GetObject" and event["sourceIPAddress"] == ATTACK_IP for event in events) == 64
    finding = json.loads(files["GuardDuty/findings.json"])["Findings"][0]
    assert finding["AccountId"] == ACCOUNT
    assert finding["Service"]["Action"]["AwsApiCallAction"]["RemoteIpDetails"]["IpAddressV4"] == ATTACK_IP
    sidecars = [(path.removesuffix(".sha256"), value.decode().split()[0])
                for path, value in files.items() if path.endswith(".sha256")]
    assert len(sidecars) == 3 and sum(sha(files[path]) != value for path, value in sidecars) == 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "data")
    parser.add_argument("--check", action="store_true", help="check the existing output byte for byte")
    args = parser.parse_args()
    files = generate()
    validate(files)
    if args.check:
        actual = {path.relative_to(args.output).as_posix() for path in args.output.rglob("*") if path.is_file()}
        if actual != set(files) or any((args.output / path).read_bytes() != value for path, value in files.items()):
            parser.exit(1, f"Generated collection differs from {args.output}\n")
    else:
        for path, value in files.items():
            destination = args.output / path
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(value)
    print(f"{len(files)} files {'checked' if args.check else 'written'} for {COMPANY}: {args.output}")


if __name__ == "__main__":
    main()
