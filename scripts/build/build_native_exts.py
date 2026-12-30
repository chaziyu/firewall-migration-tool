"""Compile optional native C++17 Python extensions in-place."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from functools import lru_cache
import hashlib
import os
import re
import shutil
import subprocess
import sys
import sysconfig
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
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


@dataclass(frozen=True)
class NativeExtensionSpec:
    module: str
    sources: tuple[Path, ...]

    @property
    def short_name(self) -> str:
        return self.module.rsplit(".", 1)[-1]


_EXTENSIONS: tuple[NativeExtensionSpec, ...] = (
    NativeExtensionSpec("fwmigrate.tsf._tsf_native", (ROOT / "src/fwmigrate/tsf/_tsf_native.cpp",)),
    NativeExtensionSpec("fwmigrate.source_reporting._fast_xlsx_native", (ROOT / "src/fwmigrate/source_reporting/_fast_xlsx_native.cpp",)),
    NativeExtensionSpec("fwmigrate.analysis.objects._ip_native", (ROOT / "src/fwmigrate/analysis/objects/_ip_native.cpp",)),
    NativeExtensionSpec("fwmigrate.analysis.objects._reference_graph_native", (ROOT / "src/fwmigrate/analysis/objects/_reference_graph_native.cpp",)),
    NativeExtensionSpec("fwmigrate.sanitization._sanitize_native", (ROOT / "src/fwmigrate/sanitization/_sanitize_native.cpp",)),
    NativeExtensionSpec(
        "fwmigrate.vendors.fortigate._fortigate_native",
        (
            ROOT / "src/fwmigrate/vendors/fortigate/native/module.cpp",
            ROOT / "src/fwmigrate/vendors/fortigate/native/parsing/tokenizer.cpp",
            ROOT / "src/fwmigrate/vendors/fortigate/native/parsing/object_parser.cpp",
            ROOT / "src/fwmigrate/vendors/fortigate/native/parsing/compact_ast.cpp",
            ROOT / "src/fwmigrate/vendors/fortigate/native/parsing/compact_parser.cpp",
            ROOT / "src/fwmigrate/vendors/fortigate/native/bindings/compact_ast_bindings.cpp",
            ROOT / "src/fwmigrate/vendors/fortigate/native/extraction/command_evaluator.cpp",
        ),
    ),
    NativeExtensionSpec("fwmigrate.vendors.juniper_srx._juniper_native", (ROOT / "src/fwmigrate/vendors/juniper_srx/_juniper_native.cpp",)),
    NativeExtensionSpec("fwmigrate.collection.checkpoint._checkpoint_native", (ROOT / "src/fwmigrate/collection/checkpoint/_checkpoint_native.cpp",)),
)


@lru_cache(maxsize=1)
def _compiler_identity() -> str:
    compiler = shutil.which("cl.exe") if os.name == "nt" else (
        shutil.which("c++") or shutil.which("g++") or shutil.which("clang++")
    )
    if compiler:
        args = [compiler, "/Bv"] if os.name == "nt" else [compiler, "--version"]
        result = subprocess.run(args, capture_output=True, text=True, check=False)
        output = (result.stdout + result.stderr).strip().splitlines()
        return f"{Path(compiler).resolve()}\n{output[0] if output else 'version-unavailable'}"
    if os.name == "nt":
        vcvars = _find_vcvars64()
        if vcvars:
            tools = vcvars.parents[3] / "VC/Tools/MSVC"
            candidates = sorted(tools.glob("*/bin/Hostx64/x64/cl.exe")) if tools.is_dir() else []
            if candidates:
                cl = candidates[-1]
                stat = cl.stat()
                return f"{cl.resolve()}\n{stat.st_size}:{stat.st_mtime_ns}"
    return "compiler-unavailable"


def native_extension_sources() -> tuple[tuple[str, tuple[Path, ...]], ...]:
    """Shared compiler-independent extension manifest."""
    return tuple((spec.module, spec.sources) for spec in _EXTENSIONS)


def native_extension_modules() -> tuple[str, ...]:
    """Return the import names represented by the native build manifest."""
    return tuple(spec.module for spec in _EXTENSIONS)


def _resolve_module_name(name_or_module: str) -> str:
    if "." in name_or_module:
        return name_or_module
    for spec in _EXTENSIONS:
        if spec.short_name == name_or_module:
            return spec.module
    raise ValueError(f"Unknown native extension: {name_or_module}")


def _extension_output_path(module: str, suffix: str, output_root: Path | None) -> Path:
    resolved_module = _resolve_module_name(module)
    parts = resolved_module.split(".")
    if output_root is None:
        return ROOT / "src" / Path(*parts[:-1]) / f"{parts[-1]}{suffix}"
    package_parts = parts[1:-1] if parts[0] == "fwmigrate" else parts[:-1]
    return output_root / Path(*package_parts) / f"{parts[-1]}{suffix}"


def _local_dependencies(sources: tuple[Path, ...]) -> tuple[Path, ...]:
    pending = list(sources)
    dependencies: set[Path] = set()
    while pending:
        source = pending.pop()
        source = source.resolve()
        if source in dependencies:
            continue
        dependencies.add(source)
        text = source.read_text(encoding="utf-8", errors="replace")
        for include in re.findall(r'^\s*#\s*include\s+"([^"]+)"', text, re.MULTILINE):
            candidates = (source.parent / include, ROOT / include)
            dependency = next((path.resolve() for path in candidates if path.is_file()), None)
            if dependency is None:
                raise FileNotFoundError(f"Unresolved local include '{include}' in {source}")
            if dependency not in dependencies:
                pending.append(dependency)
    return tuple(sorted(dependencies))


def _build_fingerprint(sources: tuple[Path, ...], *, module: str = "") -> str:
    digest = hashlib.sha256()
    if module:
        digest.update(module.encode("utf-8"))
        digest.update(b"\0")
    digest.update(_compiler_identity().encode("utf-8"))
    digest.update(b"\0")
    digest.update(sys.version.encode("utf-8"))
    digest.update(b"\0")
    digest.update((sys.implementation.cache_tag or "").encode("utf-8"))
    digest.update(b"\0")
    digest.update(sysconfig.get_platform().encode("utf-8"))
    digest.update(b"\0")
    digest.update(str(sysconfig.get_config_var("EXT_SUFFIX")).encode("utf-8"))
    digest.update(sys.platform.encode("utf-8"))
    digest.update(("/O2 /MD /EHsc /std:c++17 /DNDEBUG" if os.name == "nt" else "-O3 -std=c++17 -shared -fPIC").encode("ascii"))
    for path in _local_dependencies(sources):
        try:
            relative = path.relative_to(ROOT).as_posix()
        except ValueError:
            relative = str(path)
        digest.update(relative.encode("utf-8"))
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def _validate_unique_object_basenames(name: str, sources: tuple[Path, ...]) -> None:
    stems = [src.stem.lower() for src in sources]
    if len(stems) != len(set(stems)):
        raise ValueError(f"Duplicate C++ object basename in native extension {name}: {stems}")


def build_extension(
    name: str,
    src: Path | tuple[Path, ...],
    obj_root: Path = DEFAULT_OBJ_ROOT,
    output_root: Path | None = None,
    force: bool = False,
) -> Path:
    sources = (src,) if isinstance(src, Path) else tuple(src)
    if not sources:
        raise ValueError(f"Native extension {name} requires at least one source file")
    module = _resolve_module_name(name)
    short_name = module.rsplit(".", 1)[-1]
    _validate_unique_object_basenames(short_name, sources)
    ext_suffix = sysconfig.get_config_var("EXT_SUFFIX") or (".pyd" if os.name == "nt" else ".so")
    out = _extension_output_path(module, ext_suffix, output_root)
    out.parent.mkdir(parents=True, exist_ok=True)
    obj_dir = obj_root / short_name
    obj_dir.mkdir(parents=True, exist_ok=True)
    fingerprint_path = obj_dir / "build.fingerprint"
    fingerprint = _build_fingerprint(sources, module=module)
    if not force and out.is_file() and fingerprint_path.is_file() and fingerprint_path.read_text(encoding="ascii") == fingerprint:
        return out
    include_dir = Path(sysconfig.get_path("include"))

    if os.name == "nt":
        lib_dir = _python_lib_dir()
        py_lib = lib_dir / f"python{sys.version_info.major}{sys.version_info.minor}.lib"
        if not py_lib.is_file():
            raise FileNotFoundError(f"Python import library not found: {py_lib}")

        cl_cmd = (
            f'cl.exe /nologo /O2 /MD /EHsc /std:c++17 /DNDEBUG '
            f'/I "{include_dir}" /Fo"{obj_dir}\\\\" '
            + " ".join(f'"{source}"' for source in sources)
            + ' '
            f'/link /DLL /IMPLIB:"{obj_dir}\\{short_name}.lib" /OUT:"{out}" "{py_lib}"'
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
            raise RuntimeError(f"cl.exe failed for {short_name} with exit code {proc.returncode}")
        fingerprint_path.write_text(fingerprint, encoding="ascii")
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
        *(str(source) for source in sources),
        "-o",
        str(out),
    ]
    if sys.platform == "darwin":
        cmd.extend(["-undefined", "dynamic_lookup"])
    subprocess.run(cmd, cwd=ROOT, check=True)
    fingerprint_path.write_text(fingerprint, encoding="ascii")
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--obj-dir",
        type=Path,
        default=DEFAULT_OBJ_ROOT,
        help="Directory for intermediate C++ object and import library files.",
    )
    parser.add_argument(
        "--output-root",
        type=Path,
        help="Optional fwmigrate package root for extension outputs (for isolated installs).",
    )
    parser.add_argument("--force", action="store_true", help="Recompile extensions even when fingerprints match.")
    parser.add_argument("--extension", choices=[spec.short_name for spec in _EXTENSIONS], action="append",
                        help="Build only the selected extension(s); default builds all.")
    args = parser.parse_args(argv)
    obj_root = args.obj_dir if args.obj_dir.is_absolute() else (ROOT / args.obj_dir)
    output_root = args.output_root.resolve() if args.output_root else None
    for spec in _EXTENSIONS:
        if args.extension and spec.short_name not in args.extension:
            continue
        out = build_extension(spec.module, spec.sources, obj_root=obj_root, output_root=output_root, force=args.force)
        try:
            display_path = out.relative_to(ROOT)
        except ValueError:
            display_path = out
        print(f"Built {display_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
