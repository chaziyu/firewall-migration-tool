"""Windows-local CI runner. No commits, pushes or release publishing."""
from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
FRONTEND = ROOT / "src/frontend"
PYTHON = sys.executable
SCOPES = {
    "1": "quick", "2": "full", "3": "backend", "4": "frontend",
    "5": "native", "6": "desktop", "7": "docker", "8": "performance",
    "9": "all",
}


class Runner:
    def __init__(self, report):
        self.report = report
        self.results = []
        self.env = dict(os.environ, PYTHONUNBUFFERED="1", PYTHONIOENCODING="utf-8",
                        FWMIGRATE_DISABLE_ONLINE_CHECKS="1", DISABLE_ONLINE_CHECKS="1")
        self.env.pop("FWMIGRATE_NATIVE_MODE", None)

    def emit(self, message):
        print(message, flush=True)
        self.report.write(message + "\n")
        self.report.flush()

    def run(self, label, args, *, cwd=ROOT, mode=None):
        self.emit(f"\n=== {label} ===")
        self.emit(f"Command: {subprocess.list2cmdline([str(a) for a in args])}")
        self.emit(f"Directory: {cwd}")
        env = self.env.copy()
        if mode:
            env["FWMIGRATE_NATIVE_MODE"] = mode
            self.emit(f"FWMIGRATE_NATIVE_MODE={mode}")
        start = time.monotonic()
        try:
            with subprocess.Popen(
                args, cwd=cwd, env=env, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                errors="replace", bufsize=1,
            ) as process:
                for line in process.stdout:
                    self.emit(line.rstrip("\r\n"))
                code = process.wait()
        except OSError as exc:
            self.emit(str(exc))
            code = 1
        elapsed = time.monotonic() - start
        status = "PASS" if code == 0 else "FAIL"
        self.results.append((label, status, code, elapsed))
        self.emit(f"[{status}] {label}: exit {code}, {elapsed:.1f}s")
        return code == 0

    def skip(self, label, reason):
        self.results.append((label, "SKIP", None, 0))
        self.emit(f"[SKIP] {label}: {reason}")

    def python(self, label, *args, mode=None):
        return self.run(label, [PYTHON, *args], mode=mode)

    def dependencies(self):
        stamp = ROOT / ".venv/local-ci-dependencies.sha256"
        digest = hashlib.sha256((ROOT / "pyproject.toml").read_bytes()).hexdigest()
        probe = ["import pytest, xdist, ruff, yaml, netmiko, psutil, waitress, fwmigrate"]
        if stamp.exists() and stamp.read_text().strip() == digest:
            if self.python("Python dependency check", "-c", *probe):
                return True
        uv = ROOT / ".tools/uv.exe"
        executable = str(uv) if uv.exists() else shutil.which("uv")
        args = ([executable, "pip", "install", "--python", PYTHON] if executable
                else [PYTHON, "-m", "pip", "install"])
        if not self.run("Synchronize CI dependencies", [*args, "-e", ".[dev,collection]"]):
            return False
        stamp.parent.mkdir(exist_ok=True)
        stamp.write_text(digest, encoding="ascii")
        return True

    def npm(self, label, *args):
        npm = shutil.which("npm.cmd") or shutil.which("npm")
        if not npm:
            self.emit("Node.js/npm is missing; install the version in .node-version.")
            self.results.append((label, "FAIL", 1, 0))
            return False
        command = [npm, *args]
        if os.name == "nt" and npm.lower().endswith(".cmd"):
            command = ["cmd.exe", "/d", "/c", *command]
        return self.run(label, command, cwd=FRONTEND)

    def frontend(self, build):
        digest = hashlib.sha256((FRONTEND / "package-lock.json").read_bytes()).hexdigest()
        stamp = FRONTEND / "node_modules/.local-ci-lock"
        if not stamp.exists() or stamp.read_text().strip() != digest:
            if not self.npm("Install frontend dependencies", "ci"):
                self.skip("Frontend checks", "npm ci failed")
                return
            stamp.write_text(digest, encoding="ascii")
        self.npm("Frontend unit tests", "test")
        self.npm("Frontend lint", "run", "lint")
        if build:
            self.npm("Frontend production build", "run", "build")
        else:
            self.npm("TypeScript compilation", "exec", "--", "tsc", "-b")

    def native(self, backend, parity, fallback):
        built = self.python("Build native extensions", "scripts/build/build_native_exts.py", mode="required")
        verified = built and self.python("Verify native runtime", "scripts/build/verify_native_runtime.py",
                                         "--install-root", "src", mode="required")
        if backend:
            if verified:
                self.python("Backend regression", "-m", "pytest", "-m", "not parity", "-n", "2", "-q", mode="required")
            else:
                self.skip("Backend regression", "native build or verification failed")
        if parity:
            if verified:
                self.python("Native parity", "-m", "pytest", "-m", "parity", "-n", "2", "-q", mode="required")
            else:
                self.skip("Native parity", "native build or verification failed")
        if fallback:
            self.python("Python fallback", "-m", "pytest", "--ignore=tests/infrastructure/test_native_common_exts.py",
                        "-n", "2", "-q", mode="off")
            if built:
                self.python("Native runtime fallback checks", "-m", "pytest",
                            "tests/infrastructure/test_native_runtime.py",
                            "tests/infrastructure/test_native_common_exts.py", "-n", "2", "-q", mode="off")
            else:
                self.skip("Native runtime fallback checks", "native build failed")

    def desktop(self):
        if os.name != "nt":
            self.skip("Desktop packaging", "requires Windows")
            return
        self.env["FWMIGRATE_ACCEPTANCE_BUILD"] = "1"
        try:
            ok = self.run("Desktop production acceptance build", ["cmd.exe", "/d", "/c", "Build Desktop App.bat", "production"])
        finally:
            self.env.pop("FWMIGRATE_ACCEPTANCE_BUILD", None)
        if ok:
            self.run("WebView2 verification", ["powershell.exe", "-NoProfile", "-File", "scripts/acceptance/check_webview2.ps1"])
            self.env["FWMIGRATE_ACCEPTANCE_STAGE_DIR"] = str(ROOT / "installer/acceptance-build/dist/FirewallMigrationTool")
            evidence = ROOT / "test_output/local-ci-desktop"
            evidence.mkdir(parents=True, exist_ok=True)
            accepted = self.python("Packaged desktop acceptance", "scripts/acceptance/run_native_manifest_acceptance.py",
                                   "--evidence-dir", str(evidence))
            self.python("Validate desktop evidence", "scripts/acceptance/validate_desktop_acceptance_evidence.py",
                        "--evidence-dir", str(evidence), "--step-outcome", "success" if accepted else "failure")
        else:
            self.skip("Desktop acceptance", "production build failed")

    def summary(self):
        self.emit("\n=== LOCAL CI SUMMARY ===")
        for label, status, code, elapsed in self.results:
            self.emit(f"[{status}] {label} ({elapsed:.1f}s; exit {code})")
        counts = {s: sum(row[1] == s for row in self.results) for s in ("PASS", "FAIL", "SKIP")}
        self.emit(f"Passed: {counts['PASS']} | Failed: {counts['FAIL']} | Skipped: {counts['SKIP']}")
        return 1 if counts["FAIL"] or counts["SKIP"] else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scope", choices=list(SCOPES.values()))
    args = parser.parse_args()
    scope = args.scope
    if scope is None:
        print("Firewall Migration Tool - Local CI")
        for number, name in SCOPES.items():
            print(f" {number}. {name.title()}")
        print(" 0. Exit")
        choice = input("Select scope [2]: ").strip() or "2"
        if choice == "0":
            return 0
        scope = SCOPES.get(choice)
        if scope is None:
            print("Invalid scope.")
            return 2
    path = ROOT / f"Local CI Results - {datetime.now():%Y%m%d-%H%M%S-%f}.txt"
    with path.open("w", encoding="utf-8") as report:
        runner = Runner(report)
        runner.emit(f"Scope: {scope}\nPython: {sys.version}\nReport: {path}")
        runner.run("Git branch", ["git", "branch", "--show-current"])
        runner.run("Git revision", ["git", "rev-parse", "HEAD"])
        runner.run("Working tree status", ["git", "status", "--short"])
        if scope in {"quick", "full", "backend", "native", "all"}:
            runner.python("Compile Python", "-m", "compileall", "-q", "src", "tests", "scripts")
            if runner.dependencies():
                runner.python("Validate repository", "scripts/testing/validate_repository.py")
                runner.python("Ruff lint", "-m", "ruff", "check", "src", "tests", "scripts")
                if scope != "quick":
                    runner.native(scope in {"full", "backend", "all"}, scope in {"full", "native", "all"},
                                  scope in {"full", "native", "all"})
            else:
                runner.skip("Backend checks", "dependency setup failed")
        if scope in {"quick", "full", "frontend", "all"}:
            runner.run("Node version", ["node", "--version"])
            runner.frontend(build=scope != "quick")
        if scope in {"desktop", "all"}:
            runner.desktop()
        if scope in {"docker", "all"}:
            runner.python("Docker image smoke", "scripts/acceptance/docker_image_smoke.py")
        if scope in {"performance", "all"}:
            runner.python("Quick local performance benchmark", "scripts/benchmarks/benchmark_local_quick.py")
        result = runner.summary()
        runner.emit(f"Full report: {path}")
        return result


if __name__ == "__main__":
    raise SystemExit(main())
