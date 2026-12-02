#!/usr/bin/env python3
"""Exercise the Linux release executable's isolated Wasm worker with synthetic bytes."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import selectors
import struct
import subprocess
import tempfile


READY = b"IRMIND-HOOK-CONTAINED-v1\n"


def guest(host_function: str) -> bytes:
    def section(tag: int, body: bytes) -> bytes:
        return bytes((tag, len(body))) + body

    name = host_function.encode("ascii")
    imports = b"\x01\x06irmind" + bytes((len(name),)) + name + b"\0\x01"
    return b"".join((
        b"\0asm\x01\0\0\0",
        section(1, b"\x02\x60\0\0\x60\x02\x7f\x7f\0"),
        section(2, imports),
        section(3, b"\x01\0"),
        section(5, b"\x01\0\x01"),
        section(7, b"\x02\x06memory\x02\0\x0airmind_run\0\x01"),
        section(10, b"\x01\x08\0\x41\0\x41\x02\x10\0\x0b"),
        section(11, b"\x01\0\x41\0\x0b\x02ok"),
    ))


def frame(value: bytes) -> bytes:
    return struct.pack(">I", len(value)) + value


def probe(binary: Path, module: bytes, *, validate: bool = False, substitute: bool = False,
          request: bytes = b"{}"):
    digest = "0" * 64 if substitute else hashlib.sha256(module).hexdigest()
    args = [binary, "--irmind-hook-worker-v1", str(os.getpid()), digest]
    if validate:
        args.append("--validate")
    with tempfile.TemporaryDirectory(prefix="irmind-hook-test-") as path:
        Path(path, "irmind-containment-canary").write_bytes(b"synthetic sandbox canary")
        with subprocess.Popen(
            args, cwd=path, env={}, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as child:
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(child.stderr, selectors.EVENT_READ)
                    if not selector.select(10):
                        raise RuntimeError("hook sandbox did not report readiness")
                if child.stderr.readline() != READY:
                    raise RuntimeError("hook sandbox rejected startup")
                payload = frame(module)
                if not validate:
                    payload += frame(request)
                out, errors = child.communicate(payload, timeout=10)
                return child.returncode, out, errors
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()


def canonical(event: dict) -> bytes:
    return json.dumps(event, sort_keys=True, separators=(",", ":")).encode("ascii")


def check_templates(binary: Path):
    examples = Path(__file__).resolve().parents[2] / "examples" / "hooks"
    with tempfile.TemporaryDirectory(prefix="irmind-hook-templates-") as work:
        for name, tool, phase, fields, decision, text in (
            ("tool", "graph_summary", 0, {}, 0, ""),
            ("status", "", 2, {"model_tokens": 112, "tool_calls": 5}, 1, "Local hook ready"),
        ):
            generator = Path(work) / name
            module = generator.with_suffix(".wasm")
            subprocess.run(
                ["rustc", "--edition", "2024", "-D", "warnings", examples / f"{name}.rs", "-o", generator],
                check=True,
                timeout=60,
            )
            subprocess.run([generator, module], check=True, timeout=10)
            for invocation in (
                "80e42a62-0eb9-440a-8da8-103e1f158a51",
                "d0c7506c-5801-4ccd-a5bc-eeaea8be09f3",
            ):
                request = canonical({
                    "action": "0" * 64 if phase == 2 else "1" * 64,
                    "fields": fields, "invocation": invocation, "phase": phase,
                    "tool": tool, "version": 1,
                })
                expected = canonical({
                    "decision": decision, "invocation": invocation, "text": text, "version": 1,
                })
                status, out, errors = probe(binary, module.read_bytes(), request=request)
                assert status == 0 and out == frame(expected), (name, status, out, errors)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    binary = parser.parse_args().binary.resolve(strict=True)
    valid = guest("write_output")
    status, out, errors = probe(binary, valid, validate=True)
    assert status == 0 and not out, (status, out, errors)
    status, out, errors = probe(binary, valid)
    assert status == 0 and out == frame(b"ok"), (status, out, errors)
    status, out, errors = probe(binary, valid, substitute=True)
    assert status != 0 and not out and b"Hook module changed" in errors, (status, errors)
    for forbidden in ("open_file", "socket"):
        status, out, errors = probe(binary, guest(forbidden), validate=True)
        assert status != 0 and not out and b"Hook module rejected" in errors, (status, errors)
    check_templates(binary)
    print("The Linux distribution worker validated and ran a bounded synthetic hook under containment")


if __name__ == "__main__":
    main()
