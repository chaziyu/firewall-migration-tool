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
BUILT = ["micropip", "pydantic", "click", "pyyaml", "orjson", "lxml",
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
    subprocess.run(["npm", "run", "build", "--", "--base=./"], cwd=frontend, check=True,
                   env={**os.environ, "VITE_BROWSER_RUNTIME": "1"})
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
    (RUNTIME / "manifest.json").write_text(json.dumps({
        "built": BUILT, "wheels": [p.name for p in sorted(wheels.glob("*.whl"))],
    }))
    with zipfile.ZipFile(RUNTIME / "application.zip", "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted((ROOT / "src/fwmigrate").rglob("*")):
            if path.is_file() and path.suffix in {".py", ".json"} and "__pycache__" not in path.parts:
                archive.write(path, path.relative_to(ROOT / "src"))
    for name in ["bootstrap.js", "python-worker.mjs", "wsgi_adapter.py"]:
        shutil.copy2(Path(__file__).with_name(name), RUNTIME / name)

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
                        policy + '">\n    <script src="./browser-runtime/bootstrap.js"></script>', 1)
    index.write_text(html)
    (OUT / ".nojekyll").touch()
    print(f"Static artifact: {sum(p.stat().st_size for p in OUT.rglob('*') if p.is_file()):,} bytes")


if __name__ == "__main__":
    main()
