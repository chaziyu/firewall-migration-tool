"""Compile optional native C++17 Python extensions in-place."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import sysconfig
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OBJ_ROOT = ROOT / "installer/build/native_exts"


def _find_vcvars64() -> Path | None:
    vswhere = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / (
        "Microsoft Visual Studio/Installer/vswhere.exe"
    )
    if not vswhere.is_file():
        return None
    proc = subprocess.run(
        [
            str(vswhere),
            "-latest",
            "-products",
            "*",
            "-requires",
            "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
            "-property",
            "installationPath",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return None
    for line in proc.stdout.splitlines():
        install_dir = line.strip()
        if not install_dir:
            continue
        candidate = Path(install_dir) / "VC/Auxiliary/Build/vcvars64.bat"
        if candidate.is_file():
            return candidate
    return None


def _python_lib_dir() -> Path:
    base = Path(sys.base_prefix)
    libs = base / "libs"
    if libs.is_dir():
        return libs
    return Path(sysconfig.get_config_var("LIBDIR") or base)


_EXTENSIONS: tuple[tuple[str, Path], ...] = (
    ("_tsf_native", ROOT / "src/fwmigrate/tsf/_tsf_native.cpp"),
    ("_fast_xlsx_native", ROOT / "src/fwmigrate/source_reporting/_fast_xlsx_native.cpp"),
    ("_ip_native", ROOT / "src/fwmigrate/source_reporting/_ip_native.cpp"),
    ("_sanitize_native", ROOT / "src/fwmigrate/extraction/_sanitize_native.cpp"),
    ("_fortigate_native", ROOT / "src/fwmigrate/vendors/fortigate/_fortigate_native.cpp"),
    ("_juniper_native", ROOT / "src/fwmigrate/vendors/juniper_srx/_juniper_native.cpp"),
)


def build_extension(name: str, src: Path, obj_root: Path = DEFAULT_OBJ_ROOT) -> Path:
    ext_suffix = sysconfig.get_config_var("EXT_SUFFIX") or (".pyd" if os.name == "nt" else ".so")
    out = src.with_name(f"{name}{ext_suffix}")
    if out.is_file() and out.stat().st_mtime >= src.stat().st_mtime:
        return out
    include_dir = Path(sysconfig.get_path("include"))

    if os.name == "nt":
        obj_dir = obj_root / name
        obj_dir.mkdir(parents=True, exist_ok=True)
        lib_dir = _python_lib_dir()
        py_lib = lib_dir / f"python{sys.version_info.major}{sys.version_info.minor}.lib"
        if not py_lib.is_file():
            raise FileNotFoundError(f"Python import library not found: {py_lib}")

        cl_cmd = (
            f'cl.exe /nologo /O2 /MD /EHsc /std:c++17 /DNDEBUG '
            f'/I "{include_dir}" /Fo"{obj_dir}\\\\" "{src}" '
            f'/link /DLL /IMPLIB:"{obj_dir}\\{name}.lib" /OUT:"{out}" "{py_lib}"'
        )
        if shutil.which("cl.exe") is None:
            vcvars = _find_vcvars64()
            if vcvars is None:
                raise RuntimeError("MSVC C++ build tools (cl.exe / vcvars64.bat) were not found.")
            cmd = f'call "{vcvars}" >nul && {cl_cmd}'
            proc = subprocess.run(cmd, cwd=ROOT, shell=True, check=False)
        else:
            proc = subprocess.run(cl_cmd, cwd=ROOT, shell=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"cl.exe failed for {name} with exit code {proc.returncode}")
        return out

    cxx = shutil.which("c++") or shutil.which("g++") or shutil.which("clang++")
    if cxx is None:
        raise RuntimeError("No C++ compiler (c++/g++/clang++) found on PATH.")
    cmd = [
        cxx,
        "-O3",
        "-std=c++17",
        "-shared",
        "-fPIC",
        f"-I{include_dir}",
        str(src),
        "-o",
        str(out),
    ]
    if sys.platform == "darwin":
        cmd.extend(["-undefined", "dynamic_lookup"])
    subprocess.run(cmd, cwd=ROOT, check=True)
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--obj-dir",
        type=Path,
        default=DEFAULT_OBJ_ROOT,
        help="Directory for intermediate C++ object and import library files.",
    )
    args = parser.parse_args(argv)
    obj_root = args.obj_dir if args.obj_dir.is_absolute() else (ROOT / args.obj_dir)
    for name, src in _EXTENSIONS:
        out = build_extension(name, src, obj_root=obj_root)
        print(f"Built {out.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
