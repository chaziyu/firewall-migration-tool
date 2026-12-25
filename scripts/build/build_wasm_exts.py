"""Cross-build the existing CPython C++ extensions for the pinned Pyodide ABI.

Run on Linux with pyodide-build installed. No native application sources or
customer files are copied into the resulting wheel.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import zipfile

from scripts.build.build_native_exts import ROOT, native_extension_sources

PYODIDE_VERSION = "314.0.8"
WASM_ABI = "pyemscripten_2026_0_wasm32"
WHEEL_PREFIX = "fwmigrate_wasm_extensions-0.0.1-"
GROUPS = {
    "tsf": {"_tsf_native"},
    "excel": {"_fast_xlsx_native"},
    "core": {"_ip_native", "_reference_graph_native", "_sanitize_native",
             "_fortigate_native", "_juniper_native", "_checkpoint_native"},
}


def wheel_group(path):
    if path.name.startswith(WHEEL_PREFIX):
        return "all"
    for group in GROUPS:
        if path.name.startswith(f"fwmigrate_wasm_{group}-0.0.1-"):
            return group
    raise ValueError("Unrecognized FMT WASM wheel name")
DEFAULT_OUT = ROOT / "browser-runtime/.cache/wasm-extensions"


def validate_wheel(path: Path, expected_modules=None):
    group = wheel_group(path)
    if not path.name.endswith("-cp314-cp314-" + WASM_ABI + ".whl"):
        raise ValueError("Expected an FMT CPython 3.14 / PyEmscripten 2026.0 wheel.")
    allowed = {module for module, _ in native_extension_sources()}
    modules = set()
    with zipfile.ZipFile(path) as archive:
        for member in archive.infolist():
            name = member.filename
            parts = Path(name).parts
            if not parts or name.startswith(("/", "\\")) or "\\" in name or ".." in parts:
                raise ValueError("Unsafe wheel member")
            if member.is_dir():
                continue
            if parts[0].endswith(".dist-info"):
                continue
            if not name.endswith(".so"):
                raise ValueError("Unexpected non-extension file in FMT WASM wheel")
            module = ".".join((*parts[:-1], parts[-1].split(".")[0]))
            if module not in allowed or module in modules:
                raise ValueError("Unexpected or duplicate FMT WASM extension: " + module)
            with archive.open(member) as stream:
                if stream.read(4) != b"\0asm":
                    raise ValueError("Wheel contains a non-WebAssembly extension")
            modules.add(module)
    if not modules or (expected_modules is not None and modules != set(expected_modules)):
        raise ValueError("WASM wheel extension manifest does not match the requested build.")
    if group != 'all' and {name.rsplit('.', 1)[-1] for name in modules} != GROUPS[group]:
        raise ValueError('WASM wheel group has unexpected modules.')
    return sorted(modules)


def build(out: Path, modules: list[str] | None = None, *, group='all', install_env=True) -> Path:
    manifest = native_extension_sources()
    selected = [(name, paths) for name, paths in manifest if not modules or name in modules or name.split(".")[-1] in modules]
    if not selected or (modules and len(selected) != len(set(modules))):
        raise ValueError("Unknown or duplicate extension selection.")
    pyodide = shutil.which("pyodide")
    if not pyodide:
        raise RuntimeError("Install pyodide-build==0.39.4 in a Linux build environment first.")
    if install_env:
        subprocess.run([pyodide, "xbuildenv", "install", PYODIDE_VERSION], check=True)
    out = out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="fwmigrate-wasm-") as directory:
        stage = Path(directory)
        extensions = []
        for module, sources in selected:
            paths = []
            for source in sources:
                relative = source.relative_to(ROOT)
                target = stage / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, target)
                paths.append(relative.as_posix())
            extensions.append((module, paths))
        (stage / "pyproject.toml").write_text(
            '[build-system]\nrequires = ["setuptools>=70", "wheel"]\nbuild-backend = "setuptools.build_meta"\n',
            encoding="utf-8",
        )
        (stage / "setup.py").write_text(
            "from setuptools import setup, Extension\n"
            + "specs = " + repr(extensions) + "\n"
            + f"setup(name='fwmigrate-wasm-{group if group != 'all' else 'extensions'}', version='0.0.1', packages=[], "
              "ext_modules=[Extension(name, sources, language='c++', "
              "extra_compile_args=['-O3', '-std=c++17', '-fwasm-exceptions'], "
              "extra_link_args=['-fwasm-exceptions']) for name, sources in specs])\n",
            encoding="utf-8",
        )
        wheel_out = stage / "dist"
        subprocess.run([pyodide, "build", "--outdir", str(wheel_out)], cwd=stage, check=True)
        wheels = list(wheel_out.glob("*.whl"))
        if len(wheels) != 1:
            raise RuntimeError("Expected exactly one WASM wheel.")
        built = validate_wheel(wheels[0], [name for name, _ in selected])
        result = out / wheels[0].name
        shutil.copy2(wheels[0], result)
    print(json.dumps({"pyodide": PYODIDE_VERSION, "wheel": str(result), "modules": built}, indent=2))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--module", action="append", help="Build selected module(s); defaults to all eight.")
    parser.add_argument('--split', action='store_true')
    args = parser.parse_args()
    if args.split:
        if args.module:
            parser.error('--split cannot be combined with --module')
        for i, (group, modules) in enumerate(GROUPS.items()):
            build(args.out_dir, sorted(modules), group=group, install_env=i == 0)
    else:
        build(args.out_dir, args.module)


if __name__ == "__main__":
    main()
