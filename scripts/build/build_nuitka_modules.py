"""Selectively compile hot modules with Nuitka --module and stage for PyInstaller."""

from __future__ import annotations

import argparse
import ast
import hashlib
import importlib.machinery
import importlib.util
import os
import shutil
import subprocess
import sys
import sysconfig
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
DEFAULT_INSTALLER_BUILD = ROOT / "installer/build"

from scripts.build.build_native_exts import native_extension_modules

# Single-file pure-computation modules (never use --include-package on PEP 420 namespaces).
TARGET_MODULES: tuple[str, ...] = (
    "fwmigrate.vendors.fortigate.extraction.source_inventory",
    "fwmigrate.vendors.fortigate.extraction.primitives",
    "fwmigrate.vendors.fortigate.extraction.evaluation",
    "fwmigrate.vendors.fortigate.extraction.certificates.certificate",
    "fwmigrate.vendors.fortigate.extraction.certificates.keytab",
    "fwmigrate.vendors.fortigate.extraction.certificates.kmip",
    "fwmigrate.vendors.fortigate.extraction.certificates.ssh",
    "fwmigrate.vendors.fortigate.extraction.firewall.local_in",
    "fwmigrate.vendors.fortigate.extraction.firewall.policy_helpers",
    "fwmigrate.vendors.fortigate.extraction.identity.forticlient",
    "fwmigrate.vendors.fortigate.extraction.identity.fortitoken",
    "fwmigrate.vendors.fortigate.extraction.identity.nac",
    "fwmigrate.vendors.fortigate.extraction.identity.servers",
    "fwmigrate.vendors.fortigate.extraction.identity.user",
    "fwmigrate.vendors.fortigate.extraction.logging.netflow",
    "fwmigrate.vendors.fortigate.extraction.logging.settings",
    "fwmigrate.vendors.fortigate.extraction.logging.threat_weight",
    "fwmigrate.vendors.fortigate.extraction.network.dhcp",
    "fwmigrate.vendors.fortigate.extraction.network.fortiextender",
    "fwmigrate.vendors.fortigate.extraction.network.ipam",
    "fwmigrate.vendors.fortigate.extraction.network.sdn",
    "fwmigrate.vendors.fortigate.extraction.objects.address_template",
    "fwmigrate.vendors.fortigate.extraction.routing.dynamic",
    "fwmigrate.vendors.fortigate.extraction.routing.filters",
    "fwmigrate.vendors.fortigate.extraction.routing.multicast",
    "fwmigrate.vendors.fortigate.extraction.routing.policy_route",
    "fwmigrate.vendors.fortigate.extraction.security.antivirus",
    "fwmigrate.vendors.fortigate.extraction.security.application",
    "fwmigrate.vendors.fortigate.extraction.security.dns_filter",
    "fwmigrate.vendors.fortigate.extraction.security.file_filter",
    "fwmigrate.vendors.fortigate.extraction.security.icap",
    "fwmigrate.vendors.fortigate.extraction.security.ssl_ssh",
    "fwmigrate.vendors.fortigate.extraction.security.voip",
    "fwmigrate.vendors.fortigate.extraction.security.waf",
    "fwmigrate.vendors.fortigate.extraction.security.web_filter",
    "fwmigrate.vendors.fortigate.extraction.switching.fortilink",
    "fwmigrate.vendors.fortigate.extraction.switching.switch",
    "fwmigrate.vendors.fortigate.extraction.system.dns",
    "fwmigrate.vendors.fortigate.extraction.system.email",
    "fwmigrate.vendors.fortigate.extraction.system.ha",
    "fwmigrate.vendors.fortigate.extraction.system.ntp",
    "fwmigrate.vendors.fortigate.extraction.system.snmp",
    "fwmigrate.vendors.fortigate.extraction.vpn.ike",
    "fwmigrate.vendors.fortigate.extraction.wireless.controller",
    "fwmigrate.vendors.fortigate.extraction.coverage",
    "fwmigrate.vendors.fortigate.extraction.common",
    "fwmigrate.vendors.fortigate.extraction.extractor",
    "fwmigrate.vendors.fortigate.relationships.references.models",
    "fwmigrate.vendors.fortigate.relationships.references.index",
    "fwmigrate.vendors.fortigate.relationships.references.broken",
    "fwmigrate.vendors.fortigate.export.excel",
    "fwmigrate.vendors.fortigate.export.excel_rows.shared",
    "fwmigrate.vendors.fortigate.export.excel_rows.objects",
    "fwmigrate.vendors.fortigate.export.excel_rows.policies",
    "fwmigrate.vendors.fortigate.export.excel_rows.network",
    "fwmigrate.vendors.fortigate.export.excel_rows.vpn",
    "fwmigrate.vendors.fortigate.export.excel_rows.system",
    "fwmigrate.vendors.fortigate.export.excel_common",
    "fwmigrate.vendors.fortigate.web_report.shared",
    "fwmigrate.vendors.fortigate.web_report.summary",
    "fwmigrate.vendors.fortigate.web_report.sections",
    "fwmigrate.vendors.palo_alto.source_builder",
    "fwmigrate.vendors.palo_alto.source_accounting.models",
    "fwmigrate.vendors.palo_alto.source_accounting.coverage",
    "fwmigrate.vendors.palo_alto.source_accounting.builder",
    "fwmigrate.vendors.palo_alto.export.excel",
    "fwmigrate.vendors.palo_alto.export.excel_rows.shared",
    "fwmigrate.vendors.palo_alto.export.excel_rows.objects",
    "fwmigrate.vendors.palo_alto.export.excel_rows.policies",
    "fwmigrate.vendors.palo_alto.export.excel_rows.network",
    "fwmigrate.vendors.palo_alto.export.excel_rows.vpn",
    # Juniper SRX: command evaluation, group expansion, source accounting.
    "fwmigrate.vendors.juniper_srx.command_evaluator",
    "fwmigrate.vendors.juniper_srx.group_resolver",
    "fwmigrate.vendors.juniper_srx.provenance",
    "fwmigrate.vendors.juniper_srx.handlers.policies",
    "fwmigrate.vendors.juniper_srx.source_accounting",
    "fwmigrate.vendors.juniper_srx.transform.effective_lookup",
    "fwmigrate.vendors.juniper_srx.transform.effective_state",
    # Cisco FMC / FTD: offline SQL scanning, mapping and derived projections.
    "fwmigrate.collection.cisco_ftd.fmc.backup.sql",
    "fwmigrate.vendors.cisco_ftd.fmc.backup.mapper",
    "fwmigrate.vendors.cisco_ftd.fmc.backup.field_coverage",
    "fwmigrate.vendors.cisco_ftd.fmc.backup.snapshot.objects",
    "fwmigrate.vendors.cisco_ftd.fmc.backup.reference_evidence",
    "fwmigrate.vendors.cisco_ftd.source_accounting",
    "fwmigrate.vendors.cisco_ftd.source_inventory",
    "fwmigrate.vendors.cisco_ftd.derived.objects",
    "fwmigrate.vendors.cisco_ftd.derived.policies",
    # Cross-vendor reporting: Python-side preparation and workbook orchestration.
    "fwmigrate.source_reporting.cell_values",
    "fwmigrate.source_reporting.fast_xlsx",
    "fwmigrate.source_reporting.object_relationships",
    "fwmigrate.source_reporting.policy_relationships",
    "fwmigrate.source_reporting.address_presentation",
    "fwmigrate.source_reporting.route_relationships",
    # Check Point: archive SQL orchestration and typed source reconciliation.
    "fwmigrate.collection.checkpoint.backup_sql",
    "fwmigrate.collection.checkpoint.backup_mgmt",
    "fwmigrate.vendors.checkpoint.extraction.objects",
    "fwmigrate.vendors.checkpoint.extraction.policy",
    "fwmigrate.vendors.checkpoint.extraction.reconcile",
    "fwmigrate.vendors.checkpoint.extraction.source_inventory",
    # Shared object analysis and bounded conversion computations.
    "fwmigrate.analysis.objects.duplicates",
    "fwmigrate.analysis.objects.overlaps",
    "fwmigrate.analysis.objects.usage_index",
    "fwmigrate.analysis.objects.semantics",
    "fwmigrate.conversion.interval_partition",
    "fwmigrate.conversion.checkpoint_static_match",
    "fwmigrate.conversion.dependencies",
    # Cisco ASA: source parsing and accounting.
    "fwmigrate.vendors.cisco_asa.parser",
    "fwmigrate.vendors.cisco_asa.acl_parser",
    "fwmigrate.vendors.cisco_asa.accounting",
)

# Experimental single-file third-party package submodules (empty by default).
# Do not compile existing native dependencies or entire package trees.
THIRD_PARTY_MODULES: tuple[str, ...] = ()

NATIVE_EXTENSIONS: tuple[str, ...] = native_extension_modules()


def _compiled_extension_matches(directory: Path, stem: str) -> list[Path]:
    suffixes = dict.fromkeys((*importlib.machinery.EXTENSION_SUFFIXES, ".pyd", ".so"))
    return sorted({
        match
        for suffix in suffixes
        for match in directory.glob(f"{stem}*{suffix}")
        if not match.name.endswith(".fingerprint")
    })


def _ext_suffix() -> str:
    return sysconfig.get_config_var("EXT_SUFFIX") or (".pyd" if os.name == "nt" else ".so")


def _physical_cpu_count() -> int:
    count = os.cpu_count() or 4
    return max(1, count)


def _module_source_path(module_name: str, src_root: Path = ROOT / "src") -> Path:
    parts = module_name.split(".")
    candidate = src_root.joinpath(*parts).with_suffix(".py")
    if candidate.is_file():
        return candidate
    spec = importlib.util.find_spec(module_name)
    if spec is not None and spec.origin and spec.origin.endswith(".py"):
        return Path(spec.origin)
    raise FileNotFoundError(f"Cannot locate Python source file for module '{module_name}'")


def _resolve_relative_module(current_module: str, level: int, target_module: str | None) -> str | None:
    parts = current_module.split(".")
    if level > len(parts):
        return None
    base = parts[:-level]
    if target_module:
        return ".".join((*base, target_module))
    return ".".join(base) if base else None


def extract_hidden_imports(module_name: str, source_path: Path) -> set[str]:
    """Parse AST imports from source_path so PyInstaller retains deps inside .pyd binaries."""
    tree = ast.parse(source_path.read_text(encoding="utf-8"), filename=str(source_path))
    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.module == "__future__":
                continue
            if node.level == 0 and node.module:
                imports.add(node.module)
                for alias in node.names:
                    if alias.name == "*":
                        continue
                    candidate = f"{node.module}.{alias.name}"
                    try:
                        if importlib.util.find_spec(candidate) is not None:
                            imports.add(candidate)
                    except (ImportError, ValueError):
                        pass
            elif node.level > 0:
                resolved = _resolve_relative_module(module_name, node.level, node.module)
                if not resolved:
                    continue
                if node.module:
                    imports.add(resolved)
                else:
                    for alias in node.names:
                        if alias.name != "*":
                            imports.add(f"{resolved}.{alias.name}")
    return imports


def _compiler_identity() -> str:
    if os.name == "nt":
        cl = shutil.which("cl.exe")
        if cl:
            proc = subprocess.run([cl, "/Bv"], capture_output=True, text=True, check=False)
            lines = (proc.stdout + proc.stderr).strip().splitlines()
            return f"{Path(cl).resolve()}:{lines[0] if lines else 'unknown'}"
        return "msvc-latest"
    cxx = shutil.which("c++") or shutil.which("g++") or shutil.which("clang++")
    if cxx:
        proc = subprocess.run([cxx, "--version"], capture_output=True, text=True, check=False)
        lines = (proc.stdout + proc.stderr).strip().splitlines()
        return f"{Path(cxx).resolve()}:{lines[0] if lines else 'unknown'}"
    return "compiler-unknown"


def module_fingerprint(module_name: str, source_path: Path, *, lto: str = "no") -> str:
    """Fingerprint every input that can change a compiled module's ABI or code."""
    digest = hashlib.sha256()
    for label, value in (
        ("module", module_name),
        ("python", sys.version),
        ("implementation", sys.implementation.cache_tag or ""),
        ("platform", sysconfig.get_platform()),
        ("extension_suffix", _ext_suffix()),
        ("compiler", _compiler_identity()),
        ("nuitka_options", f"--module --msvc=latest --lto={lto}"),
    ):
        digest.update(label.encode("utf-8"))
        digest.update(b"\0")
        digest.update(value.encode("utf-8"))
        digest.update(b"\0")
    try:
        import nuitka.Version  # type: ignore[import-not-found]
        version = str(nuitka.Version.getNuitkaVersion())
    except ImportError:
        version = "missing"
    digest.update(version.encode("utf-8"))
    digest.update(b"\0")
    for path in (source_path, ROOT / "pyproject.toml", ROOT / "scripts/build/build_nuitka_modules.py"):
        resolved = path.resolve()
        root = ROOT.resolve()
        identity = resolved.relative_to(root) if resolved.is_relative_to(root) else resolved
        digest.update(identity.as_posix().encode("utf-8"))
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def needs_rebuild(source_path: Path, cached_pyd: Path, *, fingerprint: str, force: bool = False) -> bool:
    marker = cached_pyd.with_suffix(cached_pyd.suffix + ".fingerprint")
    if force or not cached_pyd.is_file() or not marker.is_file():
        return True
    try:
        return marker.read_text(encoding="ascii").strip() != fingerprint
    except OSError:
        return True


def _check_nuitka_version() -> None:
    try:
        import nuitka.Version  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            "Nuitka is not installed in the active environment. Install 'nuitka>=4.2'."
        ) from exc
    version_str = getattr(nuitka.Version, "getNuitkaVersion", lambda: "0.0")()
    parts = []
    for piece in str(version_str).split(".")[:2]:
        digits = "".join(ch for ch in piece if ch.isdigit())
        parts.append(int(digits or "0"))
    while len(parts) < 2:
        parts.append(0)
    if sys.version_info >= (3, 14) and tuple(parts) < (4, 2):
        raise RuntimeError(
            f"Python {sys.version_info.major}.{sys.version_info.minor} requires Nuitka >= 4.2 (found {version_str})."
        )


def compile_nuitka_module(
    module_name: str,
    source_path: Path,
    cache_dir: Path,
    *,
    jobs: int,
    force: bool = False,
    lto: str = "no",
) -> Path:
    """Compile one Python module to a .pyd using Nuitka --module with mtime caching."""
    stem = module_name.rsplit(".", 1)[-1]
    mod_cache = cache_dir / module_name
    expected_pyd = mod_cache / f"{stem}{_ext_suffix()}"
    fingerprint = module_fingerprint(module_name, source_path, lto=lto)
    if not needs_rebuild(source_path, expected_pyd, fingerprint=fingerprint, force=force):
        print(f"[cache] {module_name} -> {expected_pyd.name}")
        return expected_pyd

    _check_nuitka_version()
    mod_cache.mkdir(parents=True, exist_ok=True)
    for old_ext in _compiled_extension_matches(mod_cache, stem):
        if old_ext != expected_pyd:
            old_ext.unlink()

    cmd = [
        sys.executable,
        "-m",
        "nuitka",
        "--module",
        f"--output-dir={mod_cache}",
        "--msvc=latest",
        f"--lto={lto}",
        f"--jobs={jobs}",
        "--assume-yes-for-downloads",
        str(source_path),
    ]
    print(f"[nuitka] Compiling {module_name} ...")
    subprocess.run(cmd, cwd=ROOT, check=True)

    if expected_pyd.is_file():
        expected_pyd.with_suffix(expected_pyd.suffix + ".fingerprint").write_text(fingerprint, encoding="ascii")
        return expected_pyd
    matches = _compiled_extension_matches(mod_cache, stem)
    if not matches:
        raise FileNotFoundError(f"Nuitka did not produce a .pyd for {module_name} in {mod_cache}")
    matches[0].with_suffix(matches[0].suffix + ".fingerprint").write_text(fingerprint, encoding="ascii")
    return matches[0]


def _third_party_package_dir(module_name: str) -> Path:
    """Support Python package submodules only; reject ambiguous package roots."""
    top_pkg, separator, _ = module_name.partition(".")
    if not separator:
        raise ValueError(f"Third-party target must be a package submodule: {module_name}")
    spec = importlib.util.find_spec(top_pkg)
    locations = list(spec.submodule_search_locations or ()) if spec else []
    if len(locations) != 1:
        raise ValueError(f"Third-party target requires one package directory: {module_name}")
    return Path(locations[0])


def stage_workspace(
    *,
    src_package_dir: Path,
    staged_src: Path,
    staged_deps: Path,
    hidden_imports_file: Path,
    compiled_first_party: dict[str, tuple[Path, Path]],
    compiled_third_party: dict[str, tuple[Path, Path]],
) -> None:
    """Copy fwmigrate (and optional third-party packages), replacing compiled .py with .pyd."""
    if staged_src.exists():
        shutil.rmtree(staged_src)
    staged_src.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(
        src_package_dir,
        staged_src / "fwmigrate",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
    )

    hidden_imports: set[str] = set()

    for module_name, (source_path, pyd_path) in compiled_first_party.items():
        hidden_imports |= extract_hidden_imports(module_name, source_path) - {module_name}
        rel_parts = module_name.split(".")
        target_py = staged_src.joinpath(*rel_parts).with_suffix(".py")
        if target_py.is_file():
            target_py.unlink()
        target_pyd = staged_src.joinpath(*rel_parts[:-1], pyd_path.name)
        target_pyd.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(pyd_path, target_pyd)

    if staged_deps.exists():
        shutil.rmtree(staged_deps)
    if compiled_third_party:
        staged_deps.mkdir(parents=True, exist_ok=True)
        copied_roots: set[str] = set()
        for module_name, (source_path, pyd_path) in compiled_third_party.items():
            top_pkg = module_name.split(".", 1)[0]
            if top_pkg not in copied_roots:
                pkg_dir = _third_party_package_dir(module_name)
                shutil.copytree(
                    pkg_dir,
                    staged_deps / top_pkg,
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
                )
                copied_roots.add(top_pkg)
            hidden_imports |= extract_hidden_imports(module_name, source_path) - {module_name}
            rel_parts = module_name.split(".")
            target_py = staged_deps.joinpath(*rel_parts).with_suffix(".py")
            if target_py.is_file():
                target_py.unlink()
            target_pyd = staged_deps.joinpath(*rel_parts[:-1], pyd_path.name)
            target_pyd.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(pyd_path, target_pyd)

    filtered_imports = sorted(hidden_imports)
    hidden_imports_file.parent.mkdir(parents=True, exist_ok=True)
    hidden_imports_file.write_text(
        "".join(f"{name}\n" for name in filtered_imports),
        encoding="utf-8",
    )


def run_pyinstaller_staged(
    build_root: Path,
    pyinstaller_args: list[str],
) -> int:
    """Invoke PyInstaller with staged_src/staged_deps precedence and AST hidden imports."""
    staged_src = build_root / "staged_src"
    staged_deps = build_root / "staged_deps"
    hidden_imports_file = build_root / "nuitka_hidden_imports.txt"

    if not staged_src.is_dir():
        raise FileNotFoundError(f"Staged source directory not found: {staged_src}")

    extra_paths = [str(staged_src)]
    if staged_deps.is_dir():
        extra_paths.append(str(staged_deps))

    env = os.environ.copy()
    existing_pypath = env.get("PYTHONPATH", "").strip()
    env["PYTHONPATH"] = (
        os.pathsep.join([*extra_paths, existing_pypath])
        if existing_pypath
        else os.pathsep.join(extra_paths)
    )

    hidden_args: list[str] = []
    if hidden_imports_file.is_file():
        for line in hidden_imports_file.read_text(encoding="utf-8").splitlines():
            mod = line.strip()
            if mod and not mod.startswith("#"):
                hidden_args.append(f"--hidden-import={mod}")

    path_args = [arg for p in extra_paths for arg in ("--paths", p)]
    cmd = [sys.executable, "-m", "PyInstaller", *path_args, *hidden_args, *pyinstaller_args]
    proc = subprocess.run(cmd, cwd=ROOT, env=env, check=False)
    return proc.returncode


def verify_frozen_backend(
    backend_dir: Path,
    *,
    expected_modules: tuple[str, ...] = (*NATIVE_EXTENSIONS, *TARGET_MODULES, *THIRD_PARTY_MODULES),
    nuitka_modules: tuple[str, ...] = (*TARGET_MODULES, *THIRD_PARTY_MODULES),
) -> None:
    """Verify compiled .pyd files are present on disk and not shadowed in PyInstaller PYZ."""
    internal_dir = backend_dir / "_internal"
    if not internal_dir.is_dir():
        raise FileNotFoundError(f"PyInstaller _internal directory not found: {internal_dir}")

    missing: list[str] = []
    for mod in expected_modules:
        parts = mod.split(".")
        parent_dir = internal_dir.joinpath(*parts[:-1])
        stem = parts[-1]
        if not _compiled_extension_matches(parent_dir, stem):
            missing.append(mod)
    if missing:
        raise RuntimeError(f"Missing compiled .pyd files in {internal_dir}: {', '.join(missing)}")

    exe_path = backend_dir / "fwmigrate-server.exe"
    if exe_path.is_file():
        from PyInstaller.archive.readers import CArchiveReader

        archive = CArchiveReader(str(exe_path))
        pyz_name = next((name for name in archive.toc if name.endswith(".pyz") or name == "PYZ-00.pyz"), None)
        if pyz_name is not None:
            pyz = archive.open_embedded_archive(pyz_name)
            frozen_collisions = sorted(mod for mod in nuitka_modules if mod in pyz.toc)
            if frozen_collisions:
                raise RuntimeError(
                    "PyInstaller PYZ archived pure-Python copies of Nuitka modules: "
                    + ", ".join(frozen_collisions)
                )

    print(f"Verified {len(expected_modules)} compiled .pyd extensions in {backend_dir}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--build-root",
        type=Path,
        default=DEFAULT_INSTALLER_BUILD,
        help="Build root under installer/ (default: installer/build).",
    )
    parser.add_argument("--jobs", type=int, default=_physical_cpu_count(), help="Parallel C compiler jobs.")
    parser.add_argument("--clean", action="store_true", help="Clean cached Nuitka builds before compiling.")
    parser.add_argument("--force", action="store_true", help="Recompile all target modules regardless of mtime.")
    parser.add_argument("--lto", choices=("no", "yes"), default="no",
                        help="Experimental link-time optimization (default: no).")
    parser.add_argument(
        "--verify-dist",
        type=Path,
        default=None,
        help="Verify compiled .pyd modules inside a packaged PyInstaller backend directory.",
    )
    parser.add_argument(
        "--verify-native-only",
        type=Path,
        default=None,
        help="Verify only the optional native extensions in a PyInstaller backend directory.",
    )
    parser.add_argument(
        "--run-pyinstaller",
        action="store_true",
        help="Invoke PyInstaller with staged paths and AST-extracted hidden imports (args after '--').",
    )
    args, remainder = parser.parse_known_args(argv)
    if remainder and remainder[0] == "--":
        remainder = remainder[1:]

    build_root = args.build_root if args.build_root.is_absolute() else (ROOT / args.build_root)

    if args.run_pyinstaller:
        if not remainder:
            parser.error("--run-pyinstaller requires PyInstaller arguments after '--'")
        return run_pyinstaller_staged(build_root, remainder)

    if args.verify_dist is not None:
        verify_frozen_backend(args.verify_dist)
        return 0
    if args.verify_native_only is not None:
        verify_frozen_backend(args.verify_native_only, expected_modules=NATIVE_EXTENSIONS, nuitka_modules=())
        return 0

    cache_dir = build_root / "nuitka_modules"
    staged_src = build_root / "staged_src"
    staged_deps = build_root / "staged_deps"
    hidden_imports_file = build_root / "nuitka_hidden_imports.txt"

    if args.clean and cache_dir.exists():
        shutil.rmtree(cache_dir)

    for mod in THIRD_PARTY_MODULES:
        _third_party_package_dir(mod)

    compiled_first_party: dict[str, tuple[Path, Path]] = {}
    for mod in TARGET_MODULES:
        src_path = _module_source_path(mod)
        pyd_path = compile_nuitka_module(mod, src_path, cache_dir, jobs=args.jobs, force=args.force, lto=args.lto)
        compiled_first_party[mod] = (src_path, pyd_path)

    compiled_third_party: dict[str, tuple[Path, Path]] = {}
    for mod in THIRD_PARTY_MODULES:
        src_path = _module_source_path(mod)
        pyd_path = compile_nuitka_module(mod, src_path, cache_dir, jobs=args.jobs, force=args.force, lto=args.lto)
        compiled_third_party[mod] = (src_path, pyd_path)

    stage_workspace(
        src_package_dir=ROOT / "src/fwmigrate",
        staged_src=staged_src,
        staged_deps=staged_deps,
        hidden_imports_file=hidden_imports_file,
        compiled_first_party=compiled_first_party,
        compiled_third_party=compiled_third_party,
    )
    print(f"Staged mixed source tree at {staged_src}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
