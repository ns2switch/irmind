"""Synthetic validation of fd-pinned machine code and a sealed CPython program."""
import fcntl
import hashlib
import json
import os
import io
import zipfile
import sysconfig
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

BOOT = (Path(__file__).resolve().parents[1] / "crates/process-containment/src/linux/mcp_bootstrap.py").read_text()
SERVER = """
import errno, json, os, sys
import _socket as socket
for probe in (lambda: open('irmind-containment-canary', 'rb'),
              lambda: socket.socket(socket.AF_INET),
              lambda: socket.socketpair(),
              os.fork):
    try:
        probe()
    except OSError as error:
        assert error.errno in (errno.EPERM, errno.EACCES), error
    else:
        raise RuntimeError('MCP denial failed')
for frame in sys.stdin:
    request = json.loads(frame)
    if request["method"] == "initialize":
        result = {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}},
                  "serverInfo": {"name": "synthetic", "version": "1"}}
    elif request["method"] == "notifications/initialized":
        continue
    elif request["method"] == "tools/list":
        result = {"tools": []}
    else:
        raise RuntimeError("unexpected synthetic method")
    message = {"jsonrpc": "2.0", "id": request["id"], "result": result}
    os.write(1, json.dumps(message).encode("ascii") + b"\x5cn")
"""

def snapshot(data):
    digest = hashlib.sha256(data).digest()
    descriptor = os.memfd_create('irmind-prototype', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    with open(descriptor, 'wb', closefd=False) as opened:
        opened.write(data)
    fcntl.fcntl(descriptor, fcntl.F_ADD_SEALS,
                fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
    os.lseek(descriptor, 0, os.SEEK_SET)
    assert hashlib.sha256(os.pread(descriptor, len(data), 0)).digest() == digest
    return descriptor

def main():
    with TemporaryDirectory() as root:
        root = Path(root)
        (root / 'irmind-containment-canary').write_bytes(b'synthetic canary')
        bridge = Path(sys.argv[1]).resolve(strict=True)
        symbols = subprocess.check_output(['nm', '-D', '--defined-only', bridge], text=True)
        symbol, = (row.split()[-1] for row in symbols.splitlines() if row.endswith('IRMIND_MCP_POLICY_ENTRY_V1'))
        binaries = [Path(sys.executable).resolve(), bridge]
        stdlib = Path(sysconfig.get_path('stdlib'))
        extension_path = next((stdlib / 'lib-dynload').glob('_ctypes.*.so'))
        binaries.append(extension_path)
        paths = set()
        loader = None
        for binary in binaries:
            dependencies = subprocess.check_output(['ldd', binary], text=True).splitlines()
            for entry in dependencies:
                columns = entry.strip().split()
                if columns[0].startswith('/'):
                    loader = Path(columns[0]).resolve()
                elif '=>' in columns:
                    paths.add(Path(columns[2]).resolve())
        assert loader is not None
        closure = sorted(paths.difference({loader}))
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, 'w', compression=zipfile.ZIP_STORED) as out:
            for file in sorted(stdlib.rglob('*.py')):
                relative = file.relative_to(stdlib)
                if {'site-packages', 'dist-packages'}.isdisjoint(relative.parts):
                    out.writestr(relative.as_posix(), file.read_bytes())
        interpreter, policy, extension = map(lambda path: snapshot(path.read_bytes()), binaries)
        dynamic_loader = snapshot(loader.read_bytes())
        dependencies = [snapshot(file.read_bytes()) for file in closure]
        stdlib_fd = snapshot(archive.getvalue())
        script = snapshot(SERVER.encode())
        def fd_path(fd):
            return '/proc/self/fd/' + str(fd)
        executable_dependencies = [dynamic_loader, interpreter, *dependencies]
        frames = b"".join(
            json.dumps(request).encode("ascii") + b"\n"
            for request in (
                {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            )
        )
        result = subprocess.run(
            [fd_path(dynamic_loader), '--inhibit-cache', '--library-path', fd_path(stdlib_fd),
             '--preload', ':'.join(map(fd_path, dependencies)), fd_path(interpreter),
             '-s', '-S', '-B', '-P', '-c', BOOT, str(policy), str(script), str(os.getpid()),
             str(extension), symbol, *map(str, executable_dependencies)],
            pass_fds=(*executable_dependencies, policy, extension, stdlib_fd, script),
            env={'PYTHONPATH': fd_path(stdlib_fd), 'PYTHONHOME': fd_path(stdlib_fd)},
            cwd=root, input=frames, capture_output=True, timeout=5,
        )
        assert result.returncode == 0, (result.returncode, result.stderr)
        handshake, tools = map(json.loads, result.stdout.splitlines())
        assert handshake["id"] == 1
        assert handshake["result"]["protocolVersion"] == "2025-11-25"
        assert tools == {"jsonrpc": "2.0", "id": 2, "result": {"tools": []}}
        print("Verified synthetic MCP frames after native containment")
        # The identical loader and runtime with an incomplete set of qualified
        # executable mappings must fail before touching the server snapshot.
        missing = subprocess.run(
            result.args[:-1], pass_fds=(*executable_dependencies, policy, extension, stdlib_fd, script),
            env={'PYTHONPATH': fd_path(stdlib_fd), 'PYTHONHOME': fd_path(stdlib_fd)},
            cwd=root, input=frames, capture_output=True, timeout=5,
        )
        assert missing.returncode == 51 and not missing.stdout, missing
        for descriptor in (*executable_dependencies, policy, extension, stdlib_fd, script):
            os.close(descriptor)

if __name__ == '__main__':
    main()
