"""Build an experimental, self-hosted Pyodide Pages artifact, without changing app sources."""
from pathlib import Path
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tomllib
from urllib.request import urlopen
import zipfile

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "dist-web"
RUNTIME = OUT / "browser-runtime"
VERSION = "314.0.8"
CDN = f"https://cdn.jsdelivr.net/pyodide/v{VERSION}/full/"
BUILT = ["pydantic", "click", "pyyaml", "orjson", "lxml",
         "cryptography", "jinja2", "markupsafe", "pillow", "charset-normalizer",
         "typing-extensions"]
PURE = ["flask", "openpyxl", "python-docx", "reportlab", "tzdata",
        "werkzeug>=3.1", "blinker>=1.9", "itsdangerous>=2.2", "et-xmlfile>=2"]


def download(name, dest, digest=None):
    if Path(name).name != name:
        raise ValueError("Unexpected runtime filename")
    with urlopen(CDN + name, timeout=120) as response:
        data = response.read()
    if digest and hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"Checksum mismatch: {name}")
    (dest / name).write_bytes(data)


def main():
    frontend = ROOT / "src/frontend"
    subprocess.run(["npm", "ci"], cwd=frontend, check=True)
    build_id = subprocess.check_output(["git", "rev-parse", "--short=12", "HEAD"], cwd=ROOT, text=True).strip()
    subprocess.run(["npm", "run", "build", "--", "--base=./"], cwd=frontend, check=True,
                   env={**os.environ, "VITE_BROWSER_RUNTIME": "1", "VITE_BROWSER_BUILD": build_id})
    if OUT.exists():
        shutil.rmtree(OUT)
    shutil.copytree(frontend / "dist", OUT)
    RUNTIME.mkdir()
    runtime = RUNTIME / "pyodide"
    runtime.mkdir()
    for name in ["pyodide.mjs", "pyodide.asm.mjs", "pyodide.asm.wasm",
                 "python_stdlib.zip", "pyodide-lock.json"]:
        download(name, runtime)
    packages = json.loads((runtime / "pyodide-lock.json").read_text())["packages"]
    done = set()

    def package(name):
        name = name.lower().replace("_", "-")
        if name in done:
            return
        done.add(name)
        entry = packages[name]
        for dependency in entry.get("depends", []):
            package(dependency)
        download(entry["file_name"], runtime, entry["sha256"])

    for name in BUILT:
        package(name)

    requirements = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["dependencies"]
    specs = {spec.split(">")[0].split("<")[0].split("=")[0]: spec for spec in requirements}
    wheels = RUNTIME / "wheels"
    wheels.mkdir()
    subprocess.run([sys.executable, "-m", "pip", "download", "--no-deps",
                    "--only-binary=:all:", "--platform", "any", "--dest", str(wheels),
                    *(specs.get(name, name) for name in PURE)], check=True)
    # Universal wheels are installed in CI, not on every browser visit.
    wheel_paths = sorted(wheels.glob("*.whl"))
    site_packages = RUNTIME / "_site_packages"
    subprocess.run([sys.executable, "-m", "pip", "install", "--no-deps",
                    "--no-index", "--no-compile", "--target", str(site_packages),
                    *(str(path) for path in wheel_paths)], check=True)
    with zipfile.ZipFile(RUNTIME / "pure-packages.zip", "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(site_packages.rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc":
                archive.write(path, path.relative_to(site_packages))
    shutil.rmtree(site_packages)
    shutil.rmtree(wheels)
    (RUNTIME / "manifest.json").write_text(json.dumps({"built": BUILT}))
    with zipfile.ZipFile(RUNTIME / "application.zip", "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted((ROOT / "src/fwmigrate").rglob("*")):
            if path.is_file() and path.suffix in {".py", ".json"} and "__pycache__" not in path.parts:
                archive.write(path, path.relative_to(ROOT / "src"))
    for name in ["bootstrap.js", "python-worker.mjs", "wsgi_adapter.py", "migration_transport.py", "ctc-chat.mjs", "ctc-worker.mjs"]:
        shutil.copy2(Path(__file__).with_name(name), RUNTIME / name)

    # Content-address the runtime so new deployments cannot reuse stale code.
    digest = hashlib.sha256()
    for path in sorted(RUNTIME.rglob("*")):
        if path.is_file():
            digest.update(path.relative_to(RUNTIME).as_posix().encode())
            digest.update(hashlib.sha256(path.read_bytes()).digest())
    runtime_version = digest.hexdigest()[:20]
    runtime_name = "browser-runtime-" + runtime_version
    deployed_runtime = OUT / runtime_name
    RUNTIME.rename(deployed_runtime)
    assets = [path.relative_to(OUT).as_posix() for path in sorted(deployed_runtime.rglob("*")) if path.is_file()]
    cache_template = Path(__file__).with_name("static-cache.js").read_text()
    (OUT / "static-cache.js").write_text(
        "const RUNTIME_VERSION = " + json.dumps(runtime_version) + ";\n" +
        "const STATIC_ASSETS = " + json.dumps(assets) + ";\n" + cache_template
    )

    # Vite's relative base handles generated bundles. The unbundled theme script
    # and favicon also need to resolve inside the project Pages subdirectory.
    index = OUT / "index.html"
    html = index.read_text().replace('src="/theme-init.js"', 'src="./theme-init.js"')
    html = html.replace('href="/favicon.svg"', 'href="./favicon.svg"')
    policy = ("default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; "
              "worker-src 'self'; connect-src 'self'; style-src 'self' 'unsafe-inline'; "
              "img-src 'self' data: blob:; font-src 'self' data:; "
              "object-src 'none'; base-uri 'self'; form-action 'none'")
    # Install fetch interception before the existing module executes.
    html = html.replace("<head>", '<head>\n    <meta http-equiv="Content-Security-Policy" content="' +
                        policy + '">\n    <script src="./' + runtime_name + '/bootstrap.js"></script>', 1)
    index.write_text(html)
    (OUT / ".nojekyll").touch()
    print(f"Static artifact: {sum(p.stat().st_size for p in OUT.rglob('*') if p.is_file()):,} bytes")


if __name__ == "__main__":
    main()
