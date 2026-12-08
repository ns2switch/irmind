"""Generate proposed encoding examples independently of IRMind."""
import hashlib
import json
import struct
import uuid


def digest(*parts):
    return hashlib.sha256(b"".join(parts)).digest()


def u32(n):
    return struct.pack(">I", n)


def u64(n):
    return struct.pack(">Q", n)


def put(value):
    return u32(len(value)) + value


def leaf(index, path, body, outcome):
    payload = u64(index) + put(path.encode()) + bytes([3]) + u64(len(body))
    payload += digest(body) + bytes([outcome, 0])
    return payload, digest(b"irmind-acquisition-leaf-v1\0", payload)


members = [
    (100, "AWSLogs/log-a.json.gz", b"sample a", 0),
    (101, "AWSLogs/log-empty.json.gz", b"", 0),
    (102, "AWSLogs/sums.sha256", b"sample companion", 1),
]
leaves = [leaf(*row) for row in members]
left, middle, right = [row[1] for row in leaves]
pair_tag = b"irmind-acquisition-pair-v1\0"
odd_tag = b"irmind-acquisition-odd-v1\0"
group = digest(pair_tag, left, middle)
tail = digest(odd_tag, right)
root = digest(pair_tag, group, tail)
case = uuid.UUID("11111111-2222-4333-8444-555555555555").bytes
acquisition = uuid.UUID("66666666-7777-4888-8999-aaaaaaaaaaaa").bytes
header = b"irmind-acquisition-batch-v1\0" + case + acquisition
header += u64(1) + u64(100) + u32(len(members)) + root

print(json.dumps({
    "batch_header_hex": header.hex(),
    "batch_digest": digest(header).hex(),
    "root": root.hex(),
    "leaves": [
        {"ordinal": values[0], "body_hex": parts[0].hex(), "sha256": parts[1].hex()}
        for values, parts in zip(members, leaves)
    ],
    "membership": [
        {"ordinal": 101, "steps": [["left", left.hex()], ["right", tail.hex()]]},
        {"ordinal": 102, "steps": [["odd", None], ["left", group.hex()]]},
    ],
    "reject": ["same path twice", "unsafe relative path", "wrong ordinal",
               "missing odd step", "extra sibling", "changed leaf digest",
               "unsigned batch", "batch belongs to another case"],
}, indent=2))
