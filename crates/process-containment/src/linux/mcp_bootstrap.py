"""Trusted startup for the verified CPython glibc profile."""

import sys
import importlib.machinery
import importlib.util
import os


def member_identity(fd):
    metadata = os.fstat(int(fd))
    return os.major(metadata.st_dev), os.minor(metadata.st_dev), metadata.st_ino


def qualify_executable_mappings(descriptors):
    qualified = {member_identity(fd) for fd in descriptors}
    with open("/proc/self/maps", encoding="ascii") as maps:
        for row in maps:
            _, access, _, device, inode, *names = row.split()
            if "x" not in access or names in (["[vdso]"], ["[vsyscall]"]):
                continue
            major, minor = (int(value, 16) for value in device.split(":"))
            if (major, minor, int(inode)) not in qualified:
                raise RuntimeError("unqualified executable mapping")


def enter(bridge, input_file, expected_parent, extension, symbol, profiles):
    if sys.implementation.name != "cpython" or sys.version_info[:2] not in (
        (3, 11),
        (3, 12),
    ):
        raise RuntimeError("unsupported CPython version")

    # Load the reviewed native extension directly from its sealed descriptor.
    extension_path = "/proc/self/fd/" + extension
    loader = importlib.machinery.ExtensionFileLoader("_ctypes", extension_path)
    spec = importlib.util.spec_from_file_location("_ctypes", extension_path, loader=loader)
    module = importlib.util.module_from_spec(spec)
    sys.modules["_ctypes"] = module
    loader.exec_module(module)

    import ctypes
    import json

    # Common MCP server dependencies are available before file access closes.
    # Importing extension modules after the filter is installed is denied.
    assert json.loads("null") is None
    library = ctypes.CDLL("/proc/self/fd/" + bridge)
    qualify_executable_mappings([bridge, extension, *profiles])
    if not symbol.startswith("_R") or not symbol.endswith("IRMIND_MCP_POLICY_ENTRY_V1"):
        raise RuntimeError("unrecognized MCP policy bridge symbol")
    address = ctypes.c_void_p.in_dll(library, symbol).value
    if not address:
        raise RuntimeError("missing compiled MCP policy bridge")
    apply_policy = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_int, ctypes.c_int)(address)
    return apply_policy(int(input_file), int(expected_parent))


def main():
    bridge, input_file, expected_parent, extension, symbol, *profiles = sys.argv[1:]
    try:
        fd = enter(bridge, input_file, expected_parent, extension, symbol, profiles)
        if fd < 3:
            raise RuntimeError("native containment verification failed")
    except Exception:
        os.write(2, b"IRMind MCP runtime authentication or containment failed\n")
        os._exit(51)

    os.write(2, b"IRMIND-MCP-CONTAINED-v1\n")
    maximum = 1024 * 1024
    program = bytearray()
    while len(program) <= maximum:
        chunk = os.read(fd, min(65536, maximum + 1 - len(program)))
        if not chunk:
            break
        program.extend(chunk)
    os.close(fd)
    if not program or len(program) > maximum:
        os._exit(52)

    # The first byte of the server is read only after the kernel policy and
    # its native witnesses succeed. Server errors cannot amend admission.
    exec(compile(program, "<sealed MCP server>", "exec"), {"__name__": "__main__"})


main()
