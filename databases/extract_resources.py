"""Read the three embedded database resources from the exact published Windows build."""
from pathlib import Path
import ctypes as c
from ctypes import wintypes as w
import hashlib
import sys

def main():
    if len(sys.argv) != 2:
        raise SystemExit("Pass the installed lite antivirus 1.0.exe path")
    path = Path(sys.argv[1]).resolve(strict=True)
    root = Path(__file__).resolve().parents[1]
    expected = {"3d38fae2776c8cd5d1b4b0453ce61239f70c525e5970fdb1f3f98ec339a4a85e",
                "2b8e8946e09cfed6a2cc3bf4b07897e2dce96c8c94b0beda73ecbca85876622f"}
    if hashlib.sha256(path.read_bytes()).hexdigest() not in expected:
        raise SystemExit("Unexpected file. Use the original signed Lite Antivirus 1.1.7 or 1.1.3 executable.")
    k = c.WinDLL("kernel32", use_last_error=True)
    ptr = c.c_void_p
    def function(name, result, *args):
        f = getattr(k, name)
        f.argtypes = args
        f.restype = result
        return f
    load = function("LoadLibraryExW", ptr, w.LPCWSTR, ptr, w.DWORD)
    find = function("FindResourceW", ptr, ptr, ptr, ptr)
    size = function("SizeofResource", w.DWORD, ptr, ptr)
    resource = function("LoadResource", ptr, ptr, ptr)
    lock = function("LockResource", ptr, ptr)
    free = function("FreeLibrary", w.BOOL, ptr)
    module = load(str(path), None, 0x40)  # LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE
    if not module:
        raise c.WinError(c.get_last_error())
    try:
        for i, name in enumerate(("hash-iocs.txt", "databases/sha256.bin", "databases/prefilter.bin"), 101):
            item = find(module, i, 10)
            length = size(module, item) if item else 0
            address = lock(resource(module, item)) if length else None
            if not address:
                raise RuntimeError("Missing resource " + str(i))
            data = c.string_at(address, length)
            dest = root / name
            if dest.exists():
                if dest.read_bytes() != data:
                    raise RuntimeError("Refusing to overwrite " + name)
            else:
                with dest.open("xb") as out:
                    out.write(data)
            print(name, length)
    finally:
        free(module)

if __name__ == "__main__":
    main()
