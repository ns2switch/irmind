#!/usr/bin/env python3
"""Independent vectors for the proposed V13 acquisition section."""

import hashlib
import json
import struct
import uuid


def sha(*parts):
    return hashlib.sha256(b"".join(parts)).digest()


def u32(value):
    return struct.pack(">I", value)


def u64(value):
    return struct.pack(">Q", value)


def field(data):
    return u32(len(data)) + data


def frame(data):
    return u64(len(data)) + data


CASE = uuid.UUID("11111111-2222-4333-8444-555555555555")
ACQUISITION = uuid.UUID("66666666-7777-4888-8999-aaaaaaaaaaaa")
LEAF = b"irmind-acquisition-leaf-v1\0"
PAIR = b"irmind-acquisition-pair-v1\0"
ODD = b"irmind-acquisition-odd-v1\0"
BATCH = b"irmind-acquisition-batch-v1\0"
FINISH = b"irmind-acquisition-complete-v1\0"
INDEX = b"irmind-acquisition-index-batch-v1\0"
CODES = tuple(tag[:-1].removeprefix(b"irmind-").decode() for tag in (BATCH, FINISH, INDEX))


def file_row(ordinal, path, original, disposition, reason):
    identity = b"\x00" if original is None else b"\x03" + u64(len(original)) + sha(original)
    return u64(ordinal) + field(path.encode()) + identity + bytes((disposition, reason))


def merkle_layers(rows):
    layers = [[sha(LEAF, row) for row in rows]]
    while len(layers[-1]) > 1:
        children = layers[-1]
        layers.append([
            sha(PAIR, children[i], children[i + 1]) if i + 1 < len(children) else sha(ODD, children[i])
            for i in range(0, len(children), 2)
        ])
    return layers


def membership(layers, ordinal):
    index = ordinal
    steps = []
    for layer in layers[:-1]:
        if index % 2:
            steps.append({"direction": "left", "sibling": layer[index - 1].hex()})
        elif index + 1 < len(layer):
            steps.append({"direction": "right", "sibling": layer[index + 1].hex()})
        else:
            steps.append({"direction": "odd"})
        index //= 2
    return steps


def membership_vector(batch, rows, layers, first, ordinal):
    steps = membership(layers, ordinal - first)
    directions = {"left": 0, "right": 1, "odd": 2}
    wire = b"irmind-acquisition-membership-v1\0" + sha(batch) + u64(ordinal)
    wire += field(rows[ordinal - first]) + u32(len(steps))
    for step in steps:
        wire += bytes((directions[step["direction"]],))
        wire += bytes.fromhex(step.get("sibling", ""))
    return {"ordinal": ordinal, "siblings": steps, "wire_hex": wire.hex()}


def audit_bytes(kind, body, seq, previous, public):
    return (
        b"irmind-audit-v2\0" + u64(seq) + frame(str(CASE).encode()) + u64(1796688000)
        + frame(b"analyst") + frame(b"system") + frame(kind.encode())
        + frame(body.hex().encode()) + b"\x00" + previous + frame(public)
    )


def indexed(ordinal, status, rows=0, source_set=None, artifacts=()):
    body = u64(ordinal) + bytes((status,)) + u64(rows)
    body += b"\x00" if source_set is None else b"\x01" + source_set
    return body + u32(len(artifacts)) + b"".join(sorted(artifacts))


originals = (b"original synthetic A", b"", None, b"synthetic sums")
rows = [
    file_row(0, "AWSLogs/a.json.gz", originals[0], 0, 0),
    file_row(1, "AWSLogs/empty.json.gz", originals[1], 0, 0),
    file_row(2, "AWSLogs/read-error.json.gz", originals[2], 2, 1),
]
second = [file_row(3, "AWSLogs/sums.sha256", originals[3], 1, 0)]
first_tree, second_tree = merkle_layers(rows), merkle_layers(second)
common = CASE.bytes + ACQUISITION.bytes
first = BATCH + common + u64(0) + u64(0) + u32(3) + first_tree[-1][0]
last = BATCH + common + u64(1) + u64(3) + u32(1) + second_tree[-1][0]
batches = (first, last)
finish = FINISH + common + u64(4) + u64(sum(len(data) for data in originals if data is not None))
finish += u64(2) + u64(1) + u64(1) + u32(2) + sha(first) + sha(last)
index_rows = [
    indexed(0, 0, 17, sha(b"source set synthetic"), [sha(b"signed artifact synthetic")]),
    indexed(1, 1),
    indexed(2, 4),
    indexed(3, 5),
]
index = INDEX + common + u64(0) + sha(finish) + u32(len(index_rows))
index += sha(b"irmind-acquisition-index-rows-v1\0", *[field(row) for row in index_rows])
case_bytes = [first, last, finish, index]
previous = sha(b"synthetic prefix")
# Public RFC 8032 example key. The generator produces hash inputs, not signatures.
public = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
audit = []
for ordinal, (kind, body) in enumerate(zip((CODES[0], *CODES), case_bytes), start=2):
    envelope = audit_bytes(kind, body, ordinal, previous, public)
    previous = sha(envelope)
    audit.append({"sequence": ordinal, "kind": kind, "payload_hex": body.hex(), "canonical_hex": envelope.hex(), "sha256": previous.hex()})

tables = [
    sha(batch) + u32(len(records)) + b"".join(map(field, records))
    for batch, records in zip(batches, (rows, second))
]
index_table = sha(index) + u32(len(index_rows)) + b"".join(map(field, index_rows))
section = u64(len(tables)) + b"".join(map(frame, tables)) + u64(1) + frame(index_table)
print(json.dumps({
    "version": {"case": 9, "export": 13, "magic_hex": b"IRMIND-EXPORT-V13\0".hex()},
    "codes": dict(zip(("batch", "complete", "index_batch"), CODES)),
    "audit": audit,
    "leaf_bodies_hex": [row.hex() for row in rows + second],
    "layers": [[node.hex() for node in layer] for layer in first_tree],
    "membership": [membership_vector(first, rows, first_tree, 0, i) for i in range(3)]
                  + [membership_vector(last, second, second_tree, 3, 3)],
    "v13_acquisition_section_hex": section.hex(),
    "v13_acquisition_section_sha256": sha(section).hex(),
    "negative": [
        "missing or extra odd step", "left/right swapped", "singleton with an extra sibling",
        "altered leaf sha256", "ordinal outside this batch", "same relative path in two batches",
        "changed ordered batch digest in completion", "other case or acquisition UUID",
        "duplicate indexed file ordinal", "missing index disposition for acquired file",
        "index table belongs to a different completed inventory", "trailing section bytes",
    ],
}, indent=2))
