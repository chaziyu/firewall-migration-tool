"""Windows benchmark coordinator; invoked by the root BAT launcher.

Uses disposable detached worktrees and one isolated Python environment.
The only retained output is the timestamped root TXT report.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
from time import perf_counter
import traceback

ROOT = Path(__file__).resolve().parents[2]
BASELINE = "3209959b58c8fc4f1b60a90513b9358e41731a5d"
VENDORS = ("fortigate", "palo_alto")
TARGETED = (
    "tests/infrastructure/test_cache.py",
    "tests/web/test_workflows.py::test_progressive_preview_matches_full_and_restores_expired_source",
    "tests/web/test_security.py::test_preview_digest_is_bound_to_the_request_session_cookie",
    "tests/web/test_security.py::test_migration_review_cache_is_session_and_evidence_bound",
)


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True, encoding="utf-8").strip()


class Report:
    def __init__(self, path):
        self.path = path
        self.file = path.open("x", encoding="utf-8")
        self.failures = []
        self.notes = []

    def log(self, message=""):
        self.file.write(str(message) + "\n")
        self.file.flush()

    def note(self, message):
        self.notes.append(message)
        self.log("REVIEW: " + message)

    def run(self, label, command, cwd, env=None, *, required=True):
        print(label, flush=True)
        self.log(f"\n{'=' * 72}\n{label}\nCommand: {subprocess.list2cmdline([str(x) for x in command])}")
        self.log(f"Working directory: {cwd}")
        started = perf_counter()
        try:
            # Stream output to disk so completed stages survive interruption.
            process = subprocess.Popen([str(x) for x in command], cwd=cwd, env=env,
                                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                       text=True, encoding="utf-8", errors="replace")
            try:
                for line in process.stdout:
                    self.file.write(line)
                    self.file.flush()
                code = process.wait()
            except BaseException:
                process.kill()
                process.wait()
                raise
        except OSError as exc:
            self.log(f"Could not start process: {exc}")
            code = 127
        self.log(f"Exit code: {code}; elapsed: {perf_counter() - started:.3f} s")
        if code:
            if required:
                self.failures.append(f"{label}: exit {code}")
            else:
                self.note(f"{label}: exit {code}")
        return code

    def data(self, label, obj):
        self.log(f"\n--- {label} ---")
        self.log(json.dumps(obj, indent=2, default=str))

    def finish(self):
        self.log("\n=== FINAL STATUS ===")
        self.log("FAILED / INCOMPLETE" if self.failures else "COMPLETED REQUESTED SCOPE (review findings below)")
        self.log("Failures: " + json.dumps(self.failures))
        self.log("Review findings: " + json.dumps(self.notes))
        self.log("Not measured: real browser paint, WebView2 interaction, frontend heap, "
                 "packaged EXE startup, real production traffic. Flask test client is in-process.")
        self.log("Cache budgets are estimated retained bytes, not hard process RSS limits.")
        self.log("Synthetic fixtures only. Do not interpret a short-sample p95 as a reliable tail estimate.")
        self.log(f"Finished UTC: {datetime.now(timezone.utc).isoformat()}")
        self.file.close()


def clean_env(root, mode="off", *, web_mode=None):
    # Benchmark the committed defaults rather than inheriting server overrides or credentials.
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("FWMIGRATE_")}
    env.pop("PYTHONHOME", None)
    root = root.resolve()
    env["PYTHONPATH"] = os.pathsep.join((str(root / "src"), str(root)))
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    if web_mode is not None:
        env["FWMIGRATE_WEB_MODE"] = web_mode
    env["FWMIGRATE_NATIVE_MODE"] = mode
    return env


def read_json(report, label, path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        report.failures.append(f"{label}: missing/invalid JSON ({exc})")
        return None


def comparison(report, results):
    report.log("\n=== A/B LIFECYCLE COMPARISON (candidate vs baseline) ===")
    report.log("Negative latency change is faster. RSS includes all prior work in that isolated worker.")
    for vendor, size in sorted({(v, s) for _, v, s in results}):
        old = results.get(("baseline", vendor, size))
        new = results.get(("candidate", vendor, size))
        if not old or not new:
            report.note(f"{vendor}/{size}: incomplete A/B lifecycle pair")
            continue
        if old["source_sha256"] != new["source_sha256"] or old["native_mode"] != new["native_mode"]:
            report.note(f"{vendor}/{size}: source or native mode differs; comparison omitted")
            continue
        report.log(f"\n{vendor} / {size} / {new['native_mode']}")
        report.log(f"{'Operation':32} {'Old p50':>12} {'New p50':>12} {'Delta %':>10} {'Old p95':>12} {'New p95':>12}")
        for name, a in old["timings"].items():
            if name not in new["timings"]:
                continue
            z = new["timings"][name]
            x, y = a["median_ms"], z["median_ms"]
            delta = (y / x - 1) * 100 if x else float("nan")
            report.log(f"{name:32} {x:12.3f} {y:12.3f} {delta:10.1f} {a['p95_ms']:12.3f} {z['p95_ms']:12.3f}")
        if old["peak_rss_bytes"] is not None and new["peak_rss_bytes"] is not None:
            report.log(f"Peak RSS MiB: {old['peak_rss_bytes']/1048576:.1f} -> {new['peak_rss_bytes']/1048576:.1f}")
        else:
            report.note(f"{vendor}/{size}: peak RSS unavailable")
        for name, item in new["deferred_parity"].items():
            if not item["equal"] or item["actual"] != item["declared"]:
                report.note(f"{vendor}/{size}/{name}: candidate full/deferred parity or count mismatch")
            before = old["deferred_parity"].get(name)
            if before and before["sha256"] != item["sha256"]:
                report.note(f"{vendor}/{size}/{name}: A/B row fingerprint differs; inspect semantics")
        report.log(f"Final cache baseline: {json.dumps(old['final_cache'])}")
        report.log(f"Final cache candidate: {json.dumps(new['final_cache'])}")


def pipeline_comparison(report, results):
    report.log("\n=== A/B EXISTING FULL-PIPELINE COMPARISON ===")
    for vendor in VENDORS:
        before = results.get(("baseline", vendor))
        after = results.get(("candidate", vendor))
        if not before or not after:
            continue
        old_cases = {(x["size"], x["native_mode"]): x for x in before["cases"]}
        for item in after["cases"]:
            key = (item["size"], item["native_mode"])
            old = old_cases.get(key)
            if not old:
                continue
            report.log(f"\n{vendor} / {key[0]} / {key[1]}")
            for stage in ("total_wall_s", "analyze_source_s", "preview_s", "serialization_s",
                          "cache_estimation_ms", "export_s", "where_used_total_s", "policy_lookup_s"):
                a, z = old["pipeline"].get(stage), item["pipeline"].get(stage)
                if not a or not z:
                    continue
                x, y = a["median"], z["median"]
                delta = f"{(y / x - 1) * 100:+.1f}%" if x else "n/a"
                report.log(f"{stage:25} {x:.6f} -> {y:.6f} ({delta})")


def run_suite(args, report, temp, candidate_sha):
    roots = {}
    try:
        revisions = (("candidate", candidate_sha),) if args.scope == "validate" else (
            ("baseline", BASELINE), ("candidate", candidate_sha),
        )
        for name, sha in revisions:
            root = temp / name
            if report.run(f"Create {name} worktree", ["git", "worktree", "add", "--detach", root, sha], ROOT):
                return
            roots[name] = root.resolve()

        # Both commits use the same isolated dependency set and interpreter.
        venv = temp / "venv"
        if report.run("Create isolated Python environment", [sys.executable, "-m", "venv", venv], ROOT):
            return
        py = venv / "Scripts" / "python.exe" if os.name == "nt" else venv / "bin" / "python"
        candidate = roots["candidate"]
        env = clean_env(candidate)
        if report.run("Install benchmark and regression dependencies",
                      [py, "-m", "pip", "install", "-e", ".[dev,collection]", "setuptools"], candidate, env):
            return
        if report.run("Dependency consistency", [py, "-m", "pip", "check"], candidate, env):
            return
        report.run("Environment and dependency versions", [py, "-m", "pip", "freeze"], candidate, env)
        report.run("Machine information", [py, "-c",
                   "import platform,psutil; print(platform.platform()); print(platform.processor()); "
                   "print('logical CPU:', psutil.cpu_count()); print('RAM bytes:', psutil.virtual_memory().total)"],
                   candidate, env)

        # Fail early on Windows alias/path resolution or a nonfunctional preview API.
        worker = candidate / "scripts" / "benchmarks" / "benchmark_cache_lifecycle.py"
        if args.scope in ("all", "preflight", "lifecycle", "pipeline"):
            for name, root in roots.items():
                output = temp / f"{name}-preflight.json"
                label = f"{name}: preflight import and preview"
                if report.run(label, [py, worker, "--scenario", "preflight", "--output", output],
                              root, clean_env(root)):
                    return
                data = read_json(report, label, output)
                if data is None:
                    return
                report.data(label, data)

        if args.scope == "preflight":
            return

        native_ok = {}
        for name, root in roots.items():
            build_env = clean_env(root, "required")
            code = report.run(f"{name}: build native extensions", [py, "scripts/build/build_native_exts.py"],
                              root, build_env, required=False)
            native_ok[name] = not code and not report.run(
                f"{name}: verify native runtime", [py, "scripts/build/verify_native_runtime.py", "--install-root", "src"],
                root, build_env, required=False)
        native_mode = "required" if all(native_ok.values()) else "off"
        report.log(f"A/B native mode: {native_mode}; build verification: {native_ok}")
        if native_mode == "off":
            report.note("Native A/B unavailable; both versions use Python fallback. Native acceptance remains incomplete.")

        if args.scope in ("all", "validate"):
            # Candidate correctness. Continue to benchmark even when a test fails.
            report.run("Candidate Python compilation", [py, "-m", "compileall", "-q", "src", "tests", "scripts"], candidate, env)
            report.run("Candidate Ruff lint", [py, "-m", "ruff", "check", "src", "tests", "scripts"], candidate, env)
            report.run("Candidate targeted fallback regressions", [py, "-m", "pytest", *TARGETED, "-q"], candidate, env)
            if args.preset != "quick":
                report.run("Candidate full fallback regressions",
                           [py, "-m", "pytest", "--deselect=tests/infrastructure/test_native_runtime.py::test_native_sanitization_smoke",
                            "--deselect=tests/infrastructure/test_native_runtime.py::test_native_ip_processing_smoke",
                            "-n", "2", "-q"],
                           candidate, env)
                if native_ok["candidate"]:
                    report.run("Candidate native regression including parity", [py, "-m", "pytest", "-n", "2", "-q"],
                               candidate, clean_env(candidate, "required"))
                    report.run("Candidate native parity checks with native binaries present",
                               [py, "-m", "pytest", "tests/infrastructure/test_native_runtime.py", "-n", "2", "-q"], candidate, clean_env(candidate, "required"))
                else:
                    report.note("Full candidate native regression skipped: native runtime unavailable.")
            npm = shutil.which("npm.cmd" if os.name == "nt" else "npm")
            if npm:
                def npm_command(*parts):
                    return ["cmd.exe", "/d", "/c", "npm", *parts] if os.name == "nt" else [npm, *parts]
                frontend = candidate / "src" / "frontend"
                report.run("Node version", ["node", "--version"], frontend, env)
                if not report.run("Frontend npm ci", npm_command("ci"), frontend, env):
                    for task, parts in (("tests", ("test",)), ("lint", ("run", "lint")), ("production build", ("run", "build"))):
                        report.run(f"Frontend {task}", npm_command(*parts), frontend, env)
            else:
                report.failures.append("Node/npm missing: frontend validation not run.")

        if args.scope == "validate":
            return

        sizes = ("small",) if args.preset == "quick" else ("small", "medium", "large")
        repeats = {"quick": 2, "standard": 10, "full": 30}[args.preset]
        pipeline_repeats = {"quick": 1, "standard": 3, "full": 5}[args.preset]
        warmup = 0 if args.preset == "quick" else 1
        lifecycle_results = {}
        pipeline_results = {}
        if args.scope in ("all", "lifecycle"):
            # Alternate checkout order per case to reduce systematic thermal/order bias.
            case_index = 0
            for vendor in VENDORS:
                for size in sizes:
                    order = ("baseline", "candidate") if case_index % 2 == 0 else ("candidate", "baseline")
                    case_index += 1
                    for name in order:
                        root = roots[name]
                        output = temp / f"{name}-{vendor}-{size}-lifecycle.json"
                        command = [py, worker, "--vendor", vendor, "--size", size, "--repeat", str(repeats),
                                   "--warmup", str(warmup), "--output", output]
                        if name == "baseline":
                            command.append("--legacy")
                        label = f"{name}: lifecycle {vendor}/{size}"
                        if not report.run(label, command, root, clean_env(root, native_mode)):
                            data = read_json(report, label, output)
                            if data is not None:
                                lifecycle_results[name, vendor, size] = data
                                report.data(label, data)
            comparison(report, lifecycle_results)

        if args.scope in ("all", "pipeline"):
            for vendor in VENDORS:
                for name, root in roots.items():
                    output = temp / f"{name}-{vendor}-pipeline.json"
                    label = f"{name}: existing full pipeline {vendor}"
                    pipeline_sizes = "small" if args.preset == "quick" else "small,medium" if args.preset == "standard" else "small,medium,large"
                    command = [py, "-m", "scripts.benchmarks.benchmark_e2e", "--vendor", vendor,
                               "--size", pipeline_sizes, "--native-mode", native_mode, "--cache-state", "both",
                               "--concurrency", "1", "--warmup", str(warmup), "--repeat", str(pipeline_repeats),
                               "--json-out", output]
                    if not report.run(label, command, root, clean_env(root, native_mode, web_mode="local")):
                        data = read_json(report, label, output)
                        if data is not None:
                            pipeline_results[name, vendor] = data
            pipeline_comparison(report, pipeline_results)

        if args.scope in ("all", "lifecycle") and args.preset != "quick":
            for scenario in ("pressure", "server"):
                for name, root in roots.items():
                    output = temp / f"{name}-{scenario}.json"
                    label = f"{name}: {scenario}"
                    if not report.run(label, [py, worker, "--scenario", scenario, "--output", output],
                                      root, clean_env(root, native_mode)):
                        data = read_json(report, label, output)
                        if data is not None:
                            report.data(label, data)
    finally:
        for name, root in reversed(list(roots.items())):
            report.run(f"Remove temporary {name} worktree", ["git", "worktree", "remove", "--force", root], ROOT)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("quick", "standard", "full", "preflight", "validate", "lifecycle", "pipeline"),
                        default="standard", nargs="?")
    parser.add_argument("--preset", choices=("quick", "standard", "full"),
                        help="Sampling preset for scoped runs (default: standard).")
    args = parser.parse_args()
    args.scope = args.mode if args.mode in ("preflight", "validate", "lifecycle", "pipeline") else "all"
    args.preset = args.preset or (args.mode if args.scope == "all" else "standard")
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    path = ROOT / f"Benchmark Results - {stamp}.txt"
    report = Report(path)
    print(f"Report: {path}", flush=True)
    try:
        candidate_sha = git("rev-parse", "HEAD")
        report.log("FIREWALL MIGRATION TOOL - PERFORMANCE AND REGRESSION REPORT")
        report.log(f"Started UTC: {datetime.now(timezone.utc).isoformat()}")
        report.log(f"Scope: {args.scope}; preset: {args.preset}; baseline: {BASELINE}; candidate: {candidate_sha}")
        report.log(f"Branch: {git('rev-parse', '--abbrev-ref', 'HEAD')}")
        report.log(f"Bootstrap Python: {sys.version}; OS: {platform.platform()}; CPU count: {os.cpu_count()}")
        report.log("Uncommitted files are excluded from detached worktrees: " +
                   ("yes" if git("status", "--porcelain", "--untracked-files=no") else "none"))
        if sys.version_info[:2] != (3, 14):
            raise RuntimeError("Use Python 3.14 for a comparable benchmark and native ABI.")
        with tempfile.TemporaryDirectory(prefix="fwmigrate-bench-") as directory:
            temp = Path(directory).resolve()
            report.log(f"Canonical temporary directory: {temp}")
            run_suite(args, report, temp, candidate_sha)
    except (Exception, KeyboardInterrupt) as exc:
        report.failures.append(str(exc) or type(exc).__name__)
        report.log(traceback.format_exc())
    finally:
        report.finish()
        print(f"\nReport saved: {path}", flush=True)
    return 1 if report.failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
