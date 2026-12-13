"""Generate and verify Windows launcher versions from project metadata."""

import argparse
import ctypes
from pathlib import Path
import re
import struct
import tomllib

ROOT = Path(__file__).resolve().parents[1]


def version_parts(version: str) -> tuple[int, ...]:
    if not re.fullmatch(r"(?:0|[1-9][0-9]{0,4})(?:\.(?:0|[1-9][0-9]{0,4})){2}", version):
        raise ValueError(f"Expected major.minor.patch, got {version!r}")
    parts = tuple(map(int, version.split(".")))
    if max(parts) > 65535:
        raise ValueError("Windows version components must fit in 16 bits")
    return (*parts, 0)


def write_header(directory: Path, version: str) -> None:
    numeric = ",".join(map(str, version_parts(version)))
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "desktop_version.h").write_text(
        f'#define FWMIGRATE_VERSION_STRING "{version}"\n'
        f"#define FWMIGRATE_VERSION_NUMERIC {numeric}\n",
        encoding="ascii",
    )


def read_versions(exe: Path) -> dict[str, str]:
    # Read the same fixed fields as GetInstalledExecutableVersion, plus display strings.
    api = ctypes.WinDLL("version.dll")
    size = api.GetFileVersionInfoSizeW(str(exe), None)
    data = ctypes.create_string_buffer(size)
    if not size or not api.GetFileVersionInfoW(str(exe), 0, size, data):
        raise ValueError(f"Missing Windows version resource in {exe}")

    def query(field: str) -> tuple[int, int]:
        ptr = ctypes.c_void_p()
        length = ctypes.c_uint()
        if not api.VerQueryValueW(data, field, ctypes.byref(ptr), ctypes.byref(length)) or not ptr.value:
            raise ValueError(f"Missing {field} in {exe}")
        return ptr.value, length.value

    ptr, length = query("\\")
    if length < 52:
        raise ValueError("Incomplete VS_FIXEDFILEINFO")
    signature, _, *words = struct.unpack("<6I", ctypes.string_at(ptr, 24))
    if signature != 0xFEEF04BD:
        raise ValueError("Invalid VS_FIXEDFILEINFO")
    versions = {}
    for name, hi, lo in (("FileVersion", *words[:2]), ("ProductVersion", *words[2:])):
        versions["fixed " + name] = f"{hi >> 16}.{hi & 65535}.{lo >> 16}.{lo & 65535}"
        ptr, length = query("\\StringFileInfo\\040904B0\\" + name)
        versions[name] = ctypes.wstring_at(ptr, length).rstrip("\0")
    return versions


def verify_versions(actual: dict[str, str], version: str) -> None:
    numeric = ".".join(map(str, version_parts(version)))
    for name in ("FileVersion", "ProductVersion"):
        for field, expected in ((name, version), ("fixed " + name, numeric)):
            if actual.get(field) != expected:
                raise ValueError(f"{field}: expected {expected}, found {actual.get(field)}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--generate", type=Path)
    action.add_argument("--verify", type=Path)
    args = parser.parse_args()
    version = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    if args.generate:
        write_header(args.generate, version)
        (args.generate / "version.txt").write_text(version + "\n", encoding="ascii")
    else:
        verify_versions(read_versions(args.verify), version)
        print(f"Verified numeric and string file/product versions for {args.verify.name}: {version}")


if __name__ == "__main__":
    main()
