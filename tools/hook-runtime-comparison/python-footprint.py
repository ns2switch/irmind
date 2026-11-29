"""Identify the actual loaded interpreter library behind the Python launcher."""
import ctypes
import json
from pathlib import Path
import sys


def loaded_python():
    if sys.platform == "linux":
        for line in Path("/proc/self/maps").read_text().splitlines():
            path = line.split(maxsplit=5)[-1]
            if path.startswith("/") and Path(path).name.startswith("libpython"):
                yield Path(path)
    elif sys.platform == "darwin":
        dyld = ctypes.CDLL(None)
        dyld._dyld_image_count.restype = ctypes.c_uint32
        dyld._dyld_get_image_name.argtypes = (ctypes.c_uint32,)
        dyld._dyld_get_image_name.restype = ctypes.c_char_p
        for i in range(dyld._dyld_image_count()):
            name = dyld._dyld_get_image_name(i)
            if name:
                path = Path(name.decode())
                if path.name == "Python" or path.name.startswith("libpython"):
                    yield path
    elif sys.platform == "win32":
        from ctypes import wintypes

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.GetModuleHandleW.argtypes = (wintypes.LPCWSTR,)
        kernel.GetModuleHandleW.restype = wintypes.HMODULE
        kernel.GetModuleFileNameW.argtypes = (
            wintypes.HMODULE, wintypes.LPWSTR, wintypes.DWORD,
        )
        kernel.GetModuleFileNameW.restype = wintypes.DWORD
        library = kernel.GetModuleHandleW(f"python{sys.version_info.major}{sys.version_info.minor}.dll")
        if not library:
            raise ctypes.WinError(ctypes.get_last_error())
        path = ctypes.create_unicode_buffer(32768)
        if not kernel.GetModuleFileNameW(library, path, len(path)):
            raise ctypes.WinError(ctypes.get_last_error())
        yield Path(path.value)


def main():
    candidates = [Path(sys.executable), *loaded_python()]
    sizes = {path.name: path.stat().st_size for path in {p.resolve(strict=True) for p in candidates}}
    print(json.dumps({"python": sys.version.split()[0], "files": sizes, "bytes": sum(sizes.values())}))


if __name__ == "__main__":
    main()
