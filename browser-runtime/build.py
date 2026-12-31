"""Build a self-hosted, independently cached Pyodide static web artifact."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tomllib
from urllib.request import urlopen
import zipfile

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "dist-web"
DEFAULT_CACHE_DIR = Path(__file__).resolve().parent / ".cache"
IIS_WEB_CONFIG = ROOT / "scripts/deployment/windows-server/web.config"
VERSION = "314.0.8"
CDN = f"https://cdn.jsdelivr.net/pyodide/v{VERSION}/full/"

# Essential Pyodide WASM/built packages.
# Excluded after dependency audit:
# - lxml: 0 imports in src/fwmigrate
# - pillow: 0 imports (only transitive for reportlab)
# - charset-normalizer: 0 imports (only transitive for reportlab)
# - pyyaml: CLI-only (src/fwmigrate/main.py); 0 imports in web/browser runtime
BUILT = [
    "pydantic",
    "starlette",
    "anyio",
    "annotated-doc",
    "idna",
    "click",
    "orjson",
    "cryptography",
    "jinja2",
    "markupsafe",
    "typing-extensions",
]

# Pure-Python dependencies required by shared runtime and reporting imports.
# Optional document exporters are packaged separately and loaded on first use.
PURE_CORE = [
    "flask",
    "fastapi==0.136.1",
    "python-multipart==0.0.37",
    "tzdata",
    "werkzeug>=3.1",
    "blinker>=1.9",
    "itsdangerous>=2.2",
]
PURE_EXCEL = ["openpyxl", "et-xmlfile>=2"]
DOCUMENT_PACKAGES = {
    'word': (['python-docx'], ['lxml']),
    'pdf': (['reportlab'], ['pillow', 'charset-normalizer']),
}

PYODIDE_CORE_FILES = [
    "pyodide.mjs",
    "pyodide.asm.mjs",
    "pyodide.asm.wasm",
    "python_stdlib.zip",
    "pyodide-lock.json",
]

ENGINE_SCRIPTS = [
    "bootstrap.js",
    "python-worker.mjs",
    "wsgi_adapter.py",
    "asgi_adapter.py",
]


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _hash_directory(directory: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(directory.rglob("*")):
        if path.is_file():
            digest.update(path.relative_to(directory).as_posix().encode("utf-8"))
            digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()[:20]


def _get_cache_dir() -> Path:
    override = os.environ.get("FWMIGRATE_PYODIDE_CACHE")
    cache_dir = Path(override) if override else DEFAULT_CACHE_DIR
    return cache_dir / f"pyodide-{VERSION}"


def download(name: str, dest: Path, digest: str | None = None, *, cache_dir: Path | None = None) -> None:
    if Path(name).name != name:
        raise ValueError(f"Unexpected runtime filename: {name}")
    target = dest / name
    if cache_dir is not None:
        cache_dir.mkdir(parents=True, exist_ok=True)
        cached = cache_dir / name
        if cached.is_file():
            data = cached.read_bytes()
            if digest is None or _sha256_bytes(data) == digest:
                target.write_bytes(data)
                return
    with urlopen(CDN + name, timeout=120) as response:
        data = response.read()
    if digest and _sha256_bytes(data) != digest:
        raise ValueError(f"Checksum mismatch: {name}")
    target.write_bytes(data)
    if cache_dir is not None:
        (cache_dir / name).write_bytes(data)


def _dependency_specs() -> dict[str, str]:
    requirements = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["dependencies"]
    specs: dict[str, str] = {}
    for spec in requirements:
        pkg = spec.split(">")[0].split("<")[0].split("=")[0].strip().lower().replace("_", "-")
        specs[pkg] = spec
    return specs


def _build_pure_package_zip(
    packages: list[str],
    specs: dict[str, str],
    staging_dir: Path,
    archive_prefix: str,
    packages_dir: Path,
) -> tuple[str, str, int, list[str]]:
    wheels = staging_dir / f"wheels-{archive_prefix}"
    site_packages = staging_dir / f"site-{archive_prefix}"
    wheels.mkdir(parents=True, exist_ok=True)
    site_packages.mkdir(parents=True, exist_ok=True)

    resolved = [specs.get(name.split(">")[0].split("<")[0].split("=")[0].lower().replace("_", "-"), name) for name in packages]
    subprocess.run(
        [
            sys.executable,
            "-m",
            "pip",
            "download",
            "--no-deps",
            "--only-binary=:all:",
            "--platform",
            "any",
            "--dest",
            str(wheels),
            *resolved,
        ],
        check=True,
    )
    wheel_paths = sorted(wheels.glob("*.whl"))
    subprocess.run(
        [
            sys.executable,
            "-m",
            "pip",
            "install",
            "--no-deps",
            "--no-index",
            "--no-compile",
            "--target",
            str(site_packages),
            "--find-links",
            str(wheels),
            *resolved,
        ],
        check=True,
    )

    tmp_zip = staging_dir / f"{archive_prefix}.zip"
    with zipfile.ZipFile(tmp_zip, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path in sorted(site_packages.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(site_packages)
            # Exclude compiled bytecode and pip-generated CLI stubs.
            if "__pycache__" in rel.parts or path.suffix == ".pyc" or (rel.parts and rel.parts[0] == "bin"):
                continue
            _write_zip_member(archive, path, rel)

    full_sha = _sha256_file(tmp_zip)
    short_hash = full_sha[:16]
    final_name = f"{archive_prefix}-{short_hash}.zip"
    packages_dir.mkdir(parents=True, exist_ok=True)
    final_path = packages_dir / final_name
    shutil.move(str(tmp_zip), str(final_path))
    shutil.rmtree(site_packages, ignore_errors=True)
    shutil.rmtree(wheels, ignore_errors=True)
    return f"packages/{final_name}", full_sha, final_path.stat().st_size, [p.name for p in wheel_paths]


def _write_zip_member(archive: zipfile.ZipFile, path: Path, relative: Path) -> None:
    # Build artifacts are identified by content, not checkout or installation time.
    info = zipfile.ZipInfo(relative.as_posix(), date_time=(1980, 1, 1, 0, 0, 0))
    info.create_system = 3
    info.external_attr = 0o100644 << 16
    archive.writestr(info, path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)


def _build_application_zip(dest: Path) -> tuple[str, int]:
    src_root = ROOT / "src/fwmigrate"
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path in sorted(src_root.rglob("*")):
            if not path.is_file() or "__pycache__" in path.parts:
                continue
            if path.suffix in {".py", ".json"}:
                _write_zip_member(archive, path, path.relative_to(ROOT / "src"))
    return _sha256_file(dest), dest.stat().st_size


def _write_static_cache(
    out_dir: Path,
    *,
    runtime_version: str,
    runtime_assets: list[str],
    package_assets: list[str],
    engine_hash: str,
    engine_assets: list[str],
    assets_hash: str,
    frontend_assets: list[str],
) -> None:
    cache_template = Path(__file__).with_name("static-cache.js").read_text(encoding="utf-8")
    buckets = [
        {"name": "runtime", "version": runtime_version, "assets": runtime_assets},
        # Each package ZIP is already content-addressed. A document exporter
        # update must not invalidate the mandatory core dependency cache.
        *[
            {"name": "package-" + Path(path).stem.split("-")[0],
             "version": Path(path).stem.rsplit("-", 1)[1], "assets": [path]}
            for path in package_assets
        ],
        {"name": "engine", "version": engine_hash, "assets": engine_assets},
        {"name": "assets", "version": assets_hash, "assets": frontend_assets},
    ]
    (out_dir / "static-cache.js").write_text(
        "const CACHE_BUCKETS = " + json.dumps(buckets) + ";\n" + cache_template,
        encoding="utf-8",
    )


def _pack_release_zip(out_dir: Path, zip_path: Path) -> None:
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    if zip_path.exists():
        zip_path.unlink()
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        for path in sorted(out_dir.rglob("*")):
            if path.is_file():
                archive.write(path, path.relative_to(out_dir).as_posix())
    sha = _sha256_file(zip_path)
    sums_path = zip_path.parent / "SHA256SUMS.txt"
    sums_path.write_text(f"{sha}  {zip_path.name}\n", encoding="utf-8")
    print(f"Release ZIP: {zip_path} ({zip_path.stat().st_size:,} bytes, sha256={sha})")


def _run_npm_build(build_id: str) -> Path:
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from scripts.build.prepare_frontend import build_frontend

    browser_dist = Path(__file__).resolve().parent / ".frontend-dist"
    return build_frontend(
        target="browser",
        root=ROOT,
        out_dir=browser_dist,
        build_id=build_id,
    )


def build(*, skip_frontend: bool = False, pack_zip: bool = False, zip_out: Path | None = None,
          wasm_wheel: Path | None = None) -> dict:
    build_id = subprocess.check_output(
        ["git", "rev-parse", "--short=12", "HEAD"], cwd=ROOT, text=True
    ).strip()
    browser_dist = Path(__file__).resolve().parent / ".frontend-dist"
    if not skip_frontend:
        browser_dist = _run_npm_build(build_id)
    if not browser_dist.exists():
        raise FileNotFoundError(f"Browser frontend dist directory not found: {browser_dist}")

    if OUT.exists():
        shutil.rmtree(OUT)
    shutil.copytree(browser_dist, OUT)

    # 1. Independently cached Pyodide runtime tier.
    runtime_rel = f"runtime/pyodide-{VERSION}"
    runtime_dir = OUT / runtime_rel
    runtime_dir.mkdir(parents=True)
    cache_dir = _get_cache_dir()
    for name in PYODIDE_CORE_FILES:
        download(name, runtime_dir, cache_dir=cache_dir)
    lock_path = runtime_dir / "pyodide-lock.json"
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    packages_lock = lock["packages"]
    wasm_modules = []
    wasm_packages = []
    if wasm_wheel is None:
        raise ValueError("Static Web requires --wasm-wheel or FWMIGRATE_WASM_WHEEL covering all eight WASM extensions.")
    sys.path.insert(0, str(ROOT))
    from scripts.build.build_native_exts import native_extension_modules
    from scripts.build.build_wasm_exts import validate_wheel, wheel_group

    wheels = sorted(wasm_wheel.glob("*.whl")) if wasm_wheel.is_dir() else [wasm_wheel]
    if not wheels:
        raise ValueError("No FMT WASM wheels found.")
    groups = set()
    for wheel in wheels:
        group = wheel_group(wheel)
        modules = validate_wheel(wheel)
        if group in groups or set(modules).intersection(wasm_modules):
            raise ValueError("Duplicate WASM wheel group or extension.")
        groups.add(group)
        wasm_modules.extend(modules)
        destination = runtime_dir / wheel.name
        shutil.copy2(wheel, destination)
        package = "fwmigrate-wasm-" + ("extensions" if group == "all" else group)
        packages_lock[package] = {
            "name": package, "version": "0.0.1", "file_name": destination.name,
            "sha256": _sha256_file(destination), "depends": [], "imports": [],
            "install_dir": "site", "package_type": "package",
        }
        wasm_packages.append({"name": package, "group": group, "modules": modules})
    missing_wasm = sorted(set(native_extension_modules()) - set(wasm_modules))
    if missing_wasm:
        raise ValueError(f"Incomplete WASM wheel coverage; missing: {', '.join(missing_wasm)}")
    lock_path.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
    downloaded: set[str] = set()

    def fetch_built(pkg_name: str) -> None:
        normalized = pkg_name.lower().replace("_", "-")
        if normalized in downloaded:
            return
        downloaded.add(normalized)
        entry = packages_lock[normalized]
        for dependency in entry.get("depends", []):
            fetch_built(dependency)
        download(entry["file_name"], runtime_dir, entry["sha256"], cache_dir=cache_dir)

    for pkg_name in BUILT:
        fetch_built(pkg_name)
    for _, built_packages in DOCUMENT_PACKAGES.values():
        for pkg_name in built_packages:
            fetch_built(pkg_name)

    runtime_hash = _hash_directory(runtime_dir)
    # The lock and native wheels are part of the runtime. A version-only URL
    # can serve a previous lock/wheel from an already controlled browser tab.
    runtime_rel = f"runtime/pyodide-{VERSION}-{runtime_hash[:16]}"
    runtime_dir.rename(OUT / runtime_rel)
    runtime_dir = OUT / runtime_rel
    runtime_assets = [path.relative_to(OUT).as_posix() for path in sorted(runtime_dir.rglob("*")) if path.is_file()]

    # 2. Independently cached pure-Python dependencies.
    staging = OUT / "_staging"
    staging.mkdir(parents=True)
    packages_dir = OUT / "packages"
    specs = _dependency_specs()
    core_rel, core_sha, core_bytes, core_wheels = _build_pure_package_zip(
        PURE_CORE, specs, staging, "core", packages_dir
    )
    excel_rel, excel_sha, excel_bytes, excel_wheels = _build_pure_package_zip(
        PURE_EXCEL, specs, staging, "excel", packages_dir
    )
    document_packages = {}
    for name, (pure, built_packages) in DOCUMENT_PACKAGES.items():
        rel, sha, size, wheels = _build_pure_package_zip(pure, specs, staging, name, packages_dir)
        document_packages[name] = {"url": f"../../{rel}", "sha256": sha, "bytes": size,
                                   "wheels": wheels, "built": built_packages}
    shutil.rmtree(staging, ignore_errors=True)
    packages_hash = _sha256_bytes((core_sha + excel_sha + "".join(
        item["sha256"] for item in document_packages.values())).encode("ascii"))[:20]
    package_assets = [core_rel, excel_rel, *(item["url"].removeprefix("../../") for item in document_packages.values())]

    # 3. Independently cached application engine tier.
    engine_stage = OUT / "_engine_stage"
    engine_stage.mkdir(parents=True)
    app_zip_sha, app_zip_bytes = _build_application_zip(engine_stage / "application.zip")
    for name in ENGINE_SCRIPTS:
        shutil.copy2(Path(__file__).with_name(name), engine_stage / name)

    manifest = {
        "schemaVersion": 2,
        "pyodideVersion": VERSION,
        "runtimeUrl": f"../../{runtime_rel}/",
        "built": BUILT,
        "wasmExtensions": wasm_modules,
        "wasmPackages": wasm_packages,
        "packages": {
            "core": {"url": f"../../{core_rel}", "sha256": core_sha, "bytes": core_bytes, "wheels": core_wheels},
            "excel": {"url": f"../../{excel_rel}", "sha256": excel_sha, "bytes": excel_bytes, "wheels": excel_wheels},
            **document_packages,
        },
        "application": {"sha256": app_zip_sha, "bytes": app_zip_bytes},
        "excludedDependencies": [],
    }
    required_groups = ("core", "excel", *DOCUMENT_PACKAGES.keys())
    for group in required_groups:
        entry = manifest["packages"].get(group)
        if not entry or not entry.get("sha256") or int(entry.get("bytes", 0)) <= 0:
            raise RuntimeError(f"Required Static Web package group missing or empty: {group}")
    (engine_stage / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    engine_hash = _hash_directory(engine_stage)
    engine_rel = f"engine/{engine_hash}"
    engine_dir = OUT / engine_rel
    engine_dir.parent.mkdir(parents=True, exist_ok=True)
    engine_stage.rename(engine_dir)
    engine_assets = [path.relative_to(OUT).as_posix() for path in sorted(engine_dir.rglob("*")) if path.is_file()]

    # Independent, mutable reference assets; intentionally not service-worker cached.
    sys.path.insert(0, str(ROOT / "src"))
    from fwmigrate.analysis.maintenance import catalog_snapshot
    catalog_dir = OUT / "lifecycle"
    catalog_dir.mkdir()
    raws = {name: (ROOT / "src/fwmigrate/analysis/maintenance/lifecycle_data" / name).read_bytes()
            for name in catalog_snapshot.NAMES}
    lifecycle_manifest = catalog_snapshot.manifest_for(raws)
    for name, raw in raws.items():
        catalog_snapshot.validate_catalog(name, raw, lifecycle_manifest["files"][name])
        (catalog_dir / name).write_bytes(raw)
    (catalog_dir / "manifest.json").write_text(json.dumps(lifecycle_manifest, indent=2) + "\n", encoding="utf-8")

    # 4. Frontend hashed assets tier.
    frontend_assets = [
        path.relative_to(OUT).as_posix()
        for path in sorted(OUT.rglob("*"))
        if path.is_file() and path.relative_to(OUT).parts[0] in {"assets", "fonts"}
    ]
    assets_hash = _sha256_bytes("\n".join(frontend_assets).encode("utf-8"))[:20]

    _write_static_cache(
        OUT,
        runtime_version=f"{VERSION}-{runtime_hash[:12]}",
        runtime_assets=runtime_assets,
        package_assets=package_assets,
        engine_hash=engine_hash,
        engine_assets=engine_assets,
        assets_hash=assets_hash,
        frontend_assets=frontend_assets,
    )

    # 5. Update index.html with strict CSP and independent bootstrap script.
    shutil.copy2(Path(__file__).with_name("startup.js"), OUT / "startup.js")
    index = OUT / "index.html"
    html = index.read_text(encoding="utf-8").replace('src="/theme-init.js"', 'src="./theme-init.js"')
    html = html.replace('href="/favicon.svg"', 'href="./favicon.svg"')
    html = html.replace(
        "<head>",
        '<head>\n    <link rel="manifest" href="./manifest.webmanifest" />\n'
        '    <link rel="apple-touch-icon" sizes="180x180" href="./icons/apple-touch-icon.png" />',
        1,
    )
    policy = json.loads(Path(__file__).with_name("security-policy.json").read_text(encoding="utf-8"))["contentSecurityPolicy"]
    html = html.replace(
        "<head>",
        '<head>\n    <meta http-equiv="Content-Security-Policy" content="'
        + policy
        + '">\n    <script src="./startup.js"></script>\n    <script src="./'
        + engine_rel
        + '/bootstrap.js"></script>',
        1,
    )
    html = html.replace(
        '<div id="root"></div>',
        '<div id="root"><div id="fmt-startup" role="status" style="padding:2rem;font-family:system-ui">'
        '<p>Loading Firewall Migration Tool…</p><a href="./">Reload application</a></div></div>',
        1,
    )
    index.write_text(html, encoding="utf-8")
    (OUT / ".nojekyll").touch()

    # Copy IIS web.config if available so the artifact is ready for Windows Server deployment.
    if IIS_WEB_CONFIG.is_file():
        shutil.copy2(IIS_WEB_CONFIG, OUT / "web.config")

    total_bytes = sum(p.stat().st_size for p in OUT.rglob("*") if p.is_file())
    version_meta = {
        "buildId": build_id,
        "builtAt": datetime.now(timezone.utc).isoformat(),
        "pyodideVersion": VERSION,
        "runtimeHash": runtime_hash,
        "packagesHash": packages_hash,
        "engineHash": engine_hash,
        "assetsHash": assets_hash,
        "totalBytes": total_bytes,
        "runtimePath": runtime_rel,
        "enginePath": engine_rel,
        "packages": {"core": core_rel, "excel": excel_rel},
    }
    (OUT / "version.json").write_text(json.dumps(version_meta, indent=2) + "\n", encoding="utf-8")

    print(f"Static artifact: {total_bytes:,} bytes ({total_bytes / (1024 * 1024):.2f} MiB)")
    print(f"  runtime : {runtime_rel} ({runtime_hash[:12]})")
    print(f"  packages: {core_rel} ({core_bytes:,} B), {excel_rel} ({excel_bytes:,} B; lazy)")
    print(f"  engine  : {engine_rel} (app={app_zip_bytes:,} B)")

    if pack_zip:
        target_zip = zip_out or (ROOT / "FirewallMigrationTool-Web.zip")
        _pack_release_zip(OUT, target_zip)
    return version_meta


def serve_local() -> None:
    """Serve the generated artifact on loopback only, after a successful build."""
    from functools import partial
    from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
    import webbrowser

    url = "http://127.0.0.1:8765/"
    class StaticHandler(SimpleHTTPRequestHandler):
        # Windows MIME registry entries can label .mjs as text/plain or
        # application/octet-stream, which browsers reject for module workers.
        extensions_map = {
            **SimpleHTTPRequestHandler.extensions_map,
            ".js": "text/javascript",
            ".mjs": "text/javascript",
            ".wasm": "application/wasm",
            ".json": "application/json",
        }

        def end_headers(self):
            self.send_header("Cache-Control", "no-cache")
            super().end_headers()

    handler = partial(StaticHandler, directory=str(OUT))
    with ThreadingHTTPServer(("127.0.0.1", 8765), handler) as server:
        print(f"Static Web: {url} (Ctrl+C to stop)", flush=True)
        try:
            webbrowser.open(url)
        except webbrowser.Error:
            print(f"Open {url} in your browser.", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nStatic Web stopped.")


def main() -> int:
    parser = argparse.ArgumentParser(description="Build the self-hosted static web edition.")
    parser.add_argument("--skip-frontend", action="store_true", help="Reuse existing src/frontend/dist.")
    parser.add_argument("--pack-zip", action="store_true", help="Emit FirewallMigrationTool-Web.zip and SHA256SUMS.txt.")
    parser.add_argument("--zip-out", type=Path, default=None, help="Output path for the release ZIP.")
    parser.add_argument("--wasm-wheel", type=Path, default=None, help="Package an explicitly selected, compatible FMT WASM extension wheel.")
    parser.add_argument("--serve", action="store_true", help="Serve the completed build locally on port 8765 and open the browser.")
    parser.add_argument("--serve-only", action="store_true", help="Serve a previously completed dist-web without building.")
    args = parser.parse_args()
    if args.serve_only:
        if not (OUT / "index.html").is_file() or not (OUT / "version.json").is_file():
            parser.error("No completed dist-web build; run the launcher normally first.")
        serve_local()
        return 0
    wheel = args.wasm_wheel or (Path(os.environ['FWMIGRATE_WASM_WHEEL']) if os.environ.get('FWMIGRATE_WASM_WHEEL') else None)
    build(skip_frontend=args.skip_frontend, pack_zip=args.pack_zip, zip_out=args.zip_out, wasm_wheel=wheel)
    if args.serve:
        serve_local()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
