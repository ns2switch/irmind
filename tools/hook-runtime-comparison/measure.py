"""Matched fresh-process launch measurements on synthetic status input."""
import ctypes
import json
import math
import os
import platform
from pathlib import Path
import statistics
import subprocess
import sys
import sysconfig
import tempfile
import time


def windows_peak(pid):
    from ctypes import wintypes

    class Counters(ctypes.Structure):
        _fields_ = [
            ("size", wintypes.DWORD),
            ("faults", wintypes.DWORD),
            *[(key, ctypes.c_size_t) for key in (
                "peak", "working", "pool_peak", "pool", "nonpaged_peak",
                "nonpaged", "pagefile", "pagefile_peak",
            )],
        ]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
    psapi.GetProcessMemoryInfo.argtypes = (
        wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD,
    )
    handle = kernel.OpenProcess(0x1000 | 0x10, False, pid)
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        counters = Counters()
        counters.size = ctypes.sizeof(counters)
        if not psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.size):
            raise ctypes.WinError(ctypes.get_last_error())
        return counters.peak
    finally:
        kernel.CloseHandle(handle)


def sample(command, work, env):
    start = time.perf_counter_ns()
    # Darwin's posix_spawn avoids inheriting the observer's high-water RSS.
    darwin = sys.platform == "darwin"
    with subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=env, cwd=None if darwin else work, close_fds=not darwin,
    ) as child:
        child.stdin.write(b"\x07")
        child.stdin.flush()
        result = child.stdout.read(1)
        elapsed = time.perf_counter_ns() - start
        if result != b"\x01":
            raise RuntimeError(child.stderr.read(4096))
        if os.name == "nt":
            peak = windows_peak(child.pid)
            child.stdin.close()
            child.wait(5)
        else:
            if sys.platform == "linux":
                status = Path(f"/proc/{child.pid}/status").read_text()
                high_water = next(line for line in status.splitlines() if line.startswith("VmHWM:"))
                peak = int(high_water.split()[1]) * 1024
            child.stdin.close()
            _, code, usage = os.wait4(child.pid, 0)
            child.returncode = os.waitstatus_to_exitcode(code)
            if darwin:
                peak = usage.ru_maxrss
        if child.returncode:
            raise RuntimeError(child.stderr.read(4096))
    return elapsed / 1_000_000, peak


def result(samples):
    times, memory = zip(*samples)
    return {
        "p50_ms": round(statistics.median(times), 3),
        "p95_ms": round(sorted(times)[math.ceil(len(times) * .95) - 1], 3),
        "p95_rss_bytes": sorted(memory)[math.ceil(len(times) * .95) - 1],
        "max_rss_bytes": max(memory),
    }


def main():
    binary = Path(sys.argv[1]).resolve(strict=True)
    fixture = Path(__file__).with_name("fixture.py").resolve(strict=True)
    python = Path(sys.executable).resolve(strict=True)
    native = [str(python), "-I", "-S", "-B", str(fixture)]
    env = {}
    if os.name == "nt":
        env["SystemRoot"] = os.environ["SystemRoot"]
    if sys.platform == "linux":
        native.append(str(binary.with_name("libhook_runtime_comparison.so")))
        env["BENCH_PARENT_PID"] = str(os.getpid())
    subprocess.run([binary, "check"], check=True)
    stacks = {"python": native, "wasmi": [str(binary)]}
    values = {name: [] for name in stacks}
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        (work / "irmind-containment-canary").write_bytes(b"synthetic")
        if sys.platform == "linux":
            sample([*native, "probe"], work, env)
        for index in range(105):
            for name in (list(stacks) if index % 2 == 0 else reversed(stacks)):
                measured = sample(stacks[name], work, env)
                if index >= 5:
                    values[name].append(measured)

    lib_name = sysconfig.get_config_var("LDLIBRARY") or f"python{sys.version_info.major}{sys.version_info.minor}.dll"
    configured = sysconfig.get_config_var("LIBDIR")
    lib_candidates = [python.parent / lib_name, *([Path(configured) / lib_name] if configured else [])]
    libraries = {p.resolve() for p in lib_candidates if p.is_file() and p.resolve() != python}
    stdlib = Path(sysconfig.get_path("stdlib"))
    python_sources = [path for path in stdlib.rglob("*.py")
                      if not {"site-packages", "dist-packages"}.intersection(path.relative_to(stdlib).parts)]
    print(json.dumps({
        "platform": platform.platform(),
        "machine": platform.machine(),
        "python_version": platform.python_version(),
        "python_launcher_bytes": python.stat().st_size,
        "python_runtime_library_bytes": sum(p.stat().st_size for p in libraries),
        "python_native_barrier_bytes": binary.with_name("libhook_runtime_comparison.so").stat().st_size
            if sys.platform == "linux" else None,
        "python_stdlib_py_bytes": sum(p.stat().st_size for p in python_sources),
        "python_stdlib_py_files": len(python_sources),
        "wasmi_helper_bytes": binary.stat().st_size,
        "linux_native_barrier_verified": sys.platform == "linux",
        "guest_imports_denied": True,
        "samples_per_runtime": 100,
        **{name: result(samples) for name, samples in values.items()},
    }, indent=2))


if __name__ == "__main__":
    main()
