"""Generate proposed generic structured-record acceptance examples."""
import csv
import hashlib
import io
import json


def vector(name, content, expected):
    return {"id": name, "input": content, "sha256": hashlib.sha256(content.encode()).hexdigest(),
            "expected": expected}


def obj(name, row):
    return vector(name, json.dumps([row], separators=(",", ":"), ensure_ascii=False),
                  {"retained": [0], "category": "unknown", "outcome": "unknown"})


stamp = "2026-01-02T03:04:05Z"
mail = {"time": stamp, "sender_email": "sender@example.invalid",
        "recipient_email": "recipient@example.invalid", "subject": "Synthetic message"}
flow = {"timestamp": stamp, "source_ip": "192.0.2.9", "destination_ip": "198.51.100.4", "bytes": 42}
indicator = {"first_seen": stamp, "domain": "example.invalid", "description": "Synthetic observation"}
vulnerability = {"observed_at": stamp, "host": "host.example.invalid", "score": 5.2}
ledger = {"timestamp": stamp, "quantity": 12, "asset": "Synthetic credit"}
assessment = {"recorded_at": stamp, "finding": "Synthetic account policy check", "status": "reported"}
events = [obj(name, row) for name, row in zip(
    ("mail", "flow", "indicator", "vulnerability", "ledger", "assessment"),
    (mail, flow, indicator, vulnerability, ledger, assessment),
)]
csv_file = io.StringIO(newline="")
writer = csv.DictWriter(csv_file, list(flow), lineterminator="\n")
writer.writeheader()
writer.writerow(flow)
events += [
    vector("csv-flow", csv_file.getvalue(), {"retained": [0]}),
    vector("jsonl-flow", json.dumps(flow) + "\n" + json.dumps(mail) + "\n", {"retained": [0, 1]}),
    vector("oversized-key", json.dumps({"k" * 129: 1}), {"rejected": [0]}),
    vector("nested-limit", '{"x":' * 13 + 'null' + '}' * 13, {"rejected": [0]}),
    vector("duplicate-key", '{"x":1,"x":2}', {"rejected": [0]}),
    vector("mixed-type", '[{"host":"sample.example.invalid"},{"host":7}]',
           {"retained": [0, 1], "inferred_hosts": []}),
    vector("utc-conflict", json.dumps({"timestamp": stamp, "time": "2026-01-03T03:04:05Z"}),
           {"retained": [0], "untimed": [0]}),
    vector("missing-zone", '{"timestamp":"2026-01-02T03:04:05"}',
           {"retained": [0], "untimed": [0]}),
]
print(json.dumps(events, indent=2))
