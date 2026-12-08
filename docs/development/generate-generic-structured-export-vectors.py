#!/usr/bin/env python3
"""Independent decoder, source-record and export-link vectors for review."""

import hashlib
import json
import struct


DECODER = b"parser-structured-generic"
VERSION = b"generic-structured-source-v1"
FORMAT = b"generic-jsonl"
FORMAT_VERSION = b"generic-jsonl-v1"
SOURCE = b"sample.jsonl"
RECORD = b"irmind-source-record-v1"
CONTRACT = (
    b"irmind-source-record-v1;utf8-byte-sorted-unique-object-keys;array-order;"
    b"null=0,bool=1,number-lexeme=2,text=3,bytes=4,array=5,object=6;"
    b"record-bytes=4194304,nodes=4096,depth=32,number-bytes=128;"
    b"source-sha256,ordinal,optional-real-offset,decoder,source-reference,"
    b"source-kind,acquisition,optional-indexed-time,format,discriminators,"
    b"typed-fields,partial,members,optional-raw;length-prefix-u64-be"
)


def u64(value):
    return struct.pack(">Q", value)


def field(value):
    return u64(len(value)) + value


def sha(*data):
    return hashlib.sha256(b"".join(data)).digest()


def hex_bytes(data):
    return data.hex().encode()


def identity(tag, body):
    assert body.startswith(tag)
    return sha(body)


lines = (b'{"message":"sample one"}\n', b'{"x":0,"x":1}\n', b'{"message":"sample two"}\n')
original = b"".join(lines)
source_sha256 = hex_bytes(sha(original))
source_manifest = (
    b"irmind-source-manifest-v1\0" + field(SOURCE) + u64(len(original))
    + b"\x00\x00\x00" + field(source_sha256) + b"\x00"
)
manifest_tag = b"irmind-source-manifest-v2\0"
manifest = (
    manifest_tag + field(hex_bytes(source_manifest)) + field(DECODER) + field(VERSION)
    + bytes((15, 0, 0)) + u64(1) + b"\x00"
)
manifest_hash = identity(manifest_tag, manifest)


def canon_row(ordinal, offset, message):
    fields = b"\x06" + u64(1) + field(b"message") + b"\x03" + field(message)
    return (
        RECORD + b"\0" + field(source_sha256) + u64(ordinal) + b"\x01" + u64(offset)
        + field(DECODER) + field(VERSION) + field(SOURCE) + b"\x00\x00\x00"
        + field(FORMAT) + field(FORMAT_VERSION) + u64(0) + fields
        + b"\x00" + u64(0) + b"\x00"
    )


indexed_rows = ((0, 0, b"sample one"), (2, len(lines[0]) + len(lines[1]), b"sample two"))
records = [canon_row(*row) for row in indexed_rows]
tuples = [
    field(source_sha256) + u64(ordinal) + b"\x01" + u64(offset) + field(sha(record))
    for (ordinal, offset, _), record in zip(indexed_rows, records)
]
commitment = sha(b"irmind-source-records-commitment-v1\0", u64(2), *[field(t) for t in tuples])
set_tag = b"irmind-source-record-set-v1\0"
record_set = (
    set_tag + field(source_sha256) + field(hex_bytes(manifest_hash)) + field(SOURCE)
    + b"\x00\x00" + field(DECODER) + field(VERSION) + b"\x00" + field(RECORD)
    + field(hex_bytes(sha(b"irmind-source-contract-v1\0", field(CONTRACT))))
    + u64(1) + field(FORMAT) + field(FORMAT_VERSION) + u64(2) + u64(1) + field(hex_bytes(commitment))
)
original_frame = source_sha256 + u64(len(original)) + original
print(json.dumps({
    "decoder_id": DECODER.decode(), "decoder_version": VERSION.decode(),
    "format": [FORMAT.decode(), FORMAT_VERSION.decode()],
    "source_hex": original.hex(), "source_sha256": source_sha256.decode(),
    "source_manifest_v2_hex": manifest.hex(), "manifest_digest": manifest_hash.hex(),
    "record_commitment": commitment.hex(),
    "source_record_set_v1_hex": record_set.hex(), "record_set_digest": identity(set_tag, record_set).hex(),
    "canonical_records_hex": [record.hex() for record in records],
    "original_export_frame_hex": original_frame.hex(),
    "row_links": [{"source_sha256": source_sha256.decode(), "ordinal": n, "offset": offset,
                   "category": "unknown", "outcome": "unknown"} for n, offset, _ in indexed_rows],
    "reject": ["duplicate keys at ordinal 1", "unknown decoder version", "wrong source or ordinal",
               "ordinal beyond signed span", "record set not linked to the signed manifest",
               "artifact declares another generation", "different original bytes in export"],
}, indent=2))
