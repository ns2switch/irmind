#!/usr/bin/env python3
"""Reproduce the proposed EVTX ingestion receipt encoding examples."""

import hashlib
import json
import struct


TAG = b"irmind-evtx-ingest-summary-v1\x00"


def vector(name, manifest_byte, counts, size, expected_records, valid):
    manifest = bytes([manifest_byte]) * 32
    body = TAG + manifest + struct.pack(">IBIIIBQQ", *counts)
    return {
        "name": name,
        "manifest_sha256": manifest.hex(),
        "source_size": size,
        "source_record_set_rows": expected_records,
        "expected_valid": valid,
        "payload_hex": body.hex(),
        "payload_sha256": hashlib.sha256(body).hexdigest(),
    }


def main():
    cases = (
        ("valid_empty", 1, (0, 1, 0, 1, 0, 0, 0, 0), 69632, None, True),
        ("dirty_stale_header", 2, (1, 0, 2, 0, 0, 0, 4, 0), 135168, 4, True),
        ("dirty_unavailable_and_partial_tail", 3, (1, 1, 1, 0, 1, 1, 2, 0),
         136402, 2, True),
        ("observed_record_rejection", 4, (1, 1, 1, 0, 0, 0, 1, 1), 69632, 1, True),
        ("bad_crc_on_clean_file", 5, (0, 0, 1, 0, 0, 0, 2, 0), 69632, 2, False),
        ("invalid_boolean", 6, (1, 2, 1, 0, 0, 0, 2, 0), 69632, 2, False),
        ("invalid_chunk_total", 7, (1, 1, 1, 0, 1, 0, 2, 0), 69632, 2, False),
        ("fabricated_empty_artifact", 8, (0, 1, 1, 0, 0, 0, 0, 0), 69632, 1, False),
        ("missing_tail_marker", 9, (1, 1, 1, 0, 0, 0, 2, 0), 70866, 2, False),
        ("record_limit_exceeded", 10, (1, 1, 1, 0, 0, 0, 8_000_000, 1),
         69632, 8_000_000, False),
        ("dirty_without_valid_or_empty_chunk", 11, (1, 1, 0, 0, 1, 0, 0, 0),
         69632, None, False),
        ("record_from_unallocated_chunk", 12, (1, 1, 0, 1, 0, 0, 1, 0),
         69632, 1, False),
        ("zero_rows_partial_recovery", 13, (1, 1, 1, 0, 1, 0, 0, 1),
         135168, None, True),
    )
    print(json.dumps([vector(*case) for case in cases], indent=2))


if __name__ == "__main__":
    main()
