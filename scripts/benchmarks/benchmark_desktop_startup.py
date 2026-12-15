"""Serial Windows startup benchmark for an installed or staged desktop build.

The app is launched, awaited through shell/API readiness, then quit through its
native tray Quit command. Only the launched process tree is observed.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import platform
import statistics
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import psutil
except ImportError as exc:  # pragma: no cover - depends on benchmark environment
    raise SystemExit("Install the development extra before benchmarking: uv pip install -e '.[dev]'") from exc

_WM_COMMAND = 0x0111
_IDM_TRAY_QUIT = 40002  # scripts/native_launcher/main.cpp: IDM_TRAY_QUIT
_SMTO_ABORTIFHUNG = 0x0002
_REQUIRED_EVENTS = {
    "frontend_shell_interactive",
    "capabilities_success",
}


def _window_for_pid(pid: int) -> int | None:
    user32 = ctypes.windll.user32
    found: list[int] = []
    callback_type = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)

    def visit(hwnd: int, _lparam: int) -> bool:
        window_pid = ctypes.c_ulong()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(window_pid))
        if window_pid.value == pid and user32.IsWindowVisible(hwnd):
            found.append(hwnd)
            return False
        return True

    user32.EnumWindows(callback_type(visit), 0)
    return found[0] if found else None


def _request_quit(pid: int) -> bool:
    hwnd = _window_for_pid(pid)
    if hwnd is None:
        return False
    result = ctypes.c_size_t()
    sent = ctypes.windll.user32.SendMessageTimeoutW(
        hwnd, _WM_COMMAND, _IDM_TRAY_QUIT, 0, _SMTO_ABORTIFHUNG, 2000, ctypes.byref(result)
    )
    return bool(sent)


def _read_trace(trace_dir: Path) -> tuple[dict[str, dict[str, Any]], list[int]]:
    events: dict[str, dict[str, Any]] = {}
    pids: list[int] = []
    for path in trace_dir.glob("*.jsonl"):
        try:
            for line in path.read_text(encoding="utf-8").splitlines():
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                event = item.get("event")
                if isinstance(event, str):
                    events.setdefault(event, item)
                pid = item.get("pid")
                if isinstance(pid, int) and pid not in pids:
                    pids.append(pid)
        except OSError:
            continue
    return events, pids


def _remember_process(pid: int, known_processes: dict[int, float]) -> None:
    try:
        process = psutil.Process(pid)
        known_processes[pid] = process.create_time()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return


def _process_role(proc: psutil.Process, root_pid: int) -> str:
    if proc.pid == root_pid:
        return "launcher"
    try:
        name = proc.name().lower()
        if name == "fwmigrate-server.exe":
            return "backend"
        if name == "msedgewebview2.exe":
            kind = next((arg[7:] for arg in proc.cmdline() if arg.startswith("--type=")), "browser")
            return {
                "browser": "browser", "renderer": "renderer",
                "gpu-process": "gpu", "utility": "utility",
            }.get(kind, "other")
    except psutil.Error:
        pass
    return "other"


def _window_state(pid: int) -> str:
    hwnd = _window_for_pid(pid)
    if not hwnd:
        return "hidden_or_starting"
    user32 = ctypes.windll.user32
    if user32.IsIconic(hwnd):
        return "minimized"
    return "foreground" if user32.GetForegroundWindow() == hwnd else "background"


def _tree_snapshot(
    root: psutil.Process, known_processes: dict[int, float],
    details: list[dict[str, Any]] | None = None,
) -> tuple[int, int, float, int, int, int]:
    processes: dict[int, psutil.Process] = {root.pid: root}
    try:
        for child in root.children(recursive=True):
            processes[child.pid] = child
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        pass
    rss = private = cpu = read_bytes = write_bytes = thread_count = 0
    for proc in processes.values():
        try:
            memory = proc.memory_info()
            rss += memory.rss
            private += getattr(memory, "private", memory.vms)
            times = proc.cpu_times()
            cpu += times.user + times.system
            threads = proc.num_threads()
            thread_count += threads
            if details is not None:
                details.append({
                    "pid": proc.pid,
                    "role": _process_role(proc, root.pid),
                    "working_set_bytes": memory.rss,
                    "private_bytes": getattr(memory, "private", None),
                    "cpu_seconds": times.user + times.system,
                    "thread_count": threads,
                })
            try:
                io = proc.io_counters()
                read_bytes += io.read_bytes
                write_bytes += io.write_bytes
            except (psutil.AccessDenied, AttributeError):
                pass
            known_processes[proc.pid] = proc.create_time()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return rss, private, cpu, read_bytes, write_bytes, thread_count


def _wait_for_exit(known_processes: dict[int, float], timeout: float) -> list[int]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        alive: list[int] = []
        for pid, create_time in known_processes.items():
            try:
                process = psutil.Process(pid)
                if abs(process.create_time() - create_time) < 0.01:
                    alive.append(pid)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        if not alive:
            return []
        time.sleep(0.1)
    alive = []
    for pid, create_time in known_processes.items():
        try:
            process = psutil.Process(pid)
            if abs(process.create_time() - create_time) < 0.01:
                alive.append(pid)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return alive


def _event_perf_counter_ns(event: dict[str, Any]) -> int | None:
    value = event.get("perf_counter_ns")
    if isinstance(value, int):
        return value
    ticks = event.get("qpc_ticks")
    frequency = event.get("qpc_frequency")
    if isinstance(ticks, int) and isinstance(frequency, int) and frequency > 0:
        return ticks * 1_000_000_000 // frequency
    return None


def _elapsed_ms(start_ns: int, event: dict[str, Any]) -> float | None:
    event_ns = _event_perf_counter_ns(event)
    if event_ns is None:
        return None
    return round((event_ns - start_ns) / 1_000_000, 3)


def _machine_model() -> str:
    if os.name != "nt":
        return "unavailable"
    import winreg

    try:
        key_path = r"HARDWARE\DESCRIPTION\System\BIOS"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
            maker, _ = winreg.QueryValueEx(key, "SystemManufacturer")
            model, _ = winreg.QueryValueEx(key, "SystemProductName")
            return f"{maker} {model}".strip()
    except OSError:
        return "unavailable"


def _active_power_scheme() -> str:
    try:
        completed = subprocess.run(
            ["powercfg.exe", "/getactivescheme"], capture_output=True, text=True, timeout=5, check=False
        )
        return completed.stdout.strip() if completed.returncode == 0 else "unavailable"
    except (OSError, subprocess.SubprocessError):
        return "unavailable"


def _summarize(values: list[float]) -> dict[str, float | int | None]:
    if not values:
        return {"count": 0, "p50": None, "p95": None}
    ordered = sorted(values)
    p95_index = max(0, min(len(ordered) - 1, int((len(ordered) - 1) * 0.95 + 0.5)))
    return {
        "count": len(ordered),
        "p50": statistics.median(ordered),
        "p95": ordered[p95_index],
    }


def _defender_state() -> str:
    try:
        completed = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", "(Get-MpComputerStatus).AntivirusEnabled"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if completed.returncode == 0:
            value = completed.stdout.strip().lower()
            if value in {"true", "false"}:
                return value
    except (OSError, subprocess.SubprocessError):
        pass
    return "unavailable"


def _webview2_runtime_version() -> str:
    if os.name != "nt":
        return "unavailable"
    import winreg

    key_path = r"SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
    for root in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
            try:
                with winreg.OpenKey(root, key_path, 0, winreg.KEY_READ | view) as key:
                    version, _ = winreg.QueryValueEx(key, "pv")
                    if isinstance(version, str) and version and version != "0.0.0.0":
                        return version
            except OSError:
                continue
    program_files_x86 = os.environ.get("ProgramFiles(x86)")
    if program_files_x86:
        app_dir = Path(program_files_x86) / "Microsoft" / "EdgeWebView" / "Application"
        try:
            versions = [
                entry.name
                for entry in app_dir.iterdir()
                if entry.is_dir() and all(part.isdecimal() for part in entry.name.split("."))
            ]
            if versions:
                return max(versions, key=lambda version: tuple(int(part) for part in version.split(".")))
        except OSError:
            pass
    return "unavailable"


def run_benchmark(args: argparse.Namespace) -> dict[str, Any]:
    if os.name != "nt":
        raise SystemExit("This benchmark requires Windows.")
    exe = args.exe.resolve(strict=True)
    if not exe.is_file():
        raise SystemExit("--exe must point to a Windows executable file.")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    trace_root = output / "traces"
    trace_root.mkdir(exist_ok=True)
    run_count = args.runs
    results: list[dict[str, Any]] = []
    with exe.open("rb") as executable_file:
        exe_sha256 = hashlib.file_digest(executable_file, "sha256").hexdigest()

    for index in range(args.warmup + run_count):
        is_warmup = index < args.warmup
        run_number = index - args.warmup + 1 if not is_warmup else index + 1
        run_id = f"startup-{uuid.uuid4().hex}"
        trace_dir = trace_root / run_id
        trace_dir.mkdir()
        env = os.environ.copy()
        env["FWMIGRATE_STARTUP_TRACE_DIR"] = str(trace_dir)
        env["FWMIGRATE_STARTUP_RUN_ID"] = run_id
        launch_request_perf_ns = time.perf_counter_ns()
        proc = subprocess.Popen([str(exe)], env=env, cwd=str(exe.parent))
        process_create_return_perf_ns = time.perf_counter_ns()
        root = psutil.Process(proc.pid)
        known_processes: dict[int, float] = {proc.pid: root.create_time()}
        peak_rss = peak_private = tree_cpu = 0.0
        latest_read_bytes = latest_write_bytes = 0
        process_samples: list[dict[str, Any]] = []
        deadline = time.monotonic() + args.startup_timeout
        failure: str | None = None
        events: dict[str, dict[str, Any]] = {}
        while time.monotonic() < deadline:
            try:
                details = []
                rss, private, cpu, read_bytes, write_bytes, thread_count = _tree_snapshot(root, known_processes, details)
                peak_rss = max(peak_rss, float(rss))
                peak_private = max(peak_private, float(private))
                tree_cpu = max(tree_cpu, cpu)
                latest_read_bytes = read_bytes
                latest_write_bytes = write_bytes
                process_samples.append(
                    {
                        "elapsed_ms": (time.perf_counter_ns() - launch_request_perf_ns) / 1_000_000,
                        "window_state": _window_state(root.pid),
                        "processes": details,
                        "process_tree_working_set_bytes": rss,
                        "process_tree_private_bytes": private,
                        "process_tree_cpu_seconds": cpu,
                        "process_tree_read_bytes": read_bytes,
                        "process_tree_write_bytes": write_bytes,
                        "process_tree_thread_count": thread_count,
                    }
                )
                events, trace_pids = _read_trace(trace_dir)
                for trace_pid in trace_pids:
                    _remember_process(trace_pid, known_processes)
                if _REQUIRED_EVENTS.issubset(events):
                    break
                if proc.poll() is not None:
                    failure = f"launcher exited before readiness (exit {proc.returncode})"
                    break
            except psutil.NoSuchProcess:
                failure = "launcher exited before readiness"
                break
            time.sleep(args.sample_interval)
        else:
            failure = f"startup readiness timed out after {args.startup_timeout}s"

        first_operation_wait_timed_out = False
        if args.first_operation_timeout > 0 and "first_backend_operation_success" not in events and failure is None:
            operation_deadline = time.monotonic() + args.first_operation_timeout
            print(
                f"Run {run_number}: waiting up to {args.first_operation_timeout:g}s for a successful non-readiness API action.",
                flush=True,
            )
            while time.monotonic() < operation_deadline:
                try:
                    details = []
                    rss, private, cpu, read_bytes, write_bytes, thread_count = _tree_snapshot(root, known_processes, details)
                    peak_rss = max(peak_rss, float(rss))
                    peak_private = max(peak_private, float(private))
                    tree_cpu = max(tree_cpu, cpu)
                    latest_read_bytes = read_bytes
                    latest_write_bytes = write_bytes
                    process_samples.append(
                        {
                            "elapsed_ms": (time.perf_counter_ns() - launch_request_perf_ns) / 1_000_000,
                            "window_state": _window_state(root.pid),
                            "processes": details,
                            "process_tree_working_set_bytes": rss,
                            "process_tree_private_bytes": private,
                            "process_tree_cpu_seconds": cpu,
                            "process_tree_read_bytes": read_bytes,
                            "process_tree_write_bytes": write_bytes,
                            "process_tree_thread_count": thread_count,
                        }
                    )
                    events, trace_pids = _read_trace(trace_dir)
                    for trace_pid in trace_pids:
                        _remember_process(trace_pid, known_processes)
                    if "first_backend_operation_success" in events:
                        break
                    if proc.poll() is not None:
                        break
                except psutil.NoSuchProcess:
                    break
                time.sleep(args.sample_interval)
            first_operation_wait_timed_out = "first_backend_operation_success" not in events

        events, trace_pids = _read_trace(trace_dir)
        for trace_pid in trace_pids:
            _remember_process(trace_pid, known_processes)
        close_started = time.perf_counter()
        quit_requested = _request_quit(proc.pid) if proc.poll() is None else False
        try:
            proc.wait(timeout=args.close_timeout)
        except subprocess.TimeoutExpired:
            failure = failure or f"launcher did not close within {args.close_timeout}s"
        remaining = _wait_for_exit(known_processes, args.close_timeout)
        shutdown_seconds = time.perf_counter() - close_started if quit_requested else None
        if remaining:
            failure = failure or f"app-owned process IDs remained after close: {remaining}"

        metrics = {
            "launch_request_to_shell_ms": _elapsed_ms(launch_request_perf_ns, events.get("frontend_shell_interactive", {})),
            "launch_request_to_native_first_paint_ms": _elapsed_ms(launch_request_perf_ns, events.get("native_first_paint", {})),
            "process_create_return_to_shell_ms": _elapsed_ms(process_create_return_perf_ns, events.get("frontend_shell_interactive", {})),
            "launch_request_to_capabilities_ms": _elapsed_ms(launch_request_perf_ns, events.get("capabilities_success", {})),
            "launch_request_to_first_operation_ms": _elapsed_ms(launch_request_perf_ns, events.get("first_backend_operation_success", {})),
            "launcher_entry_to_shell_ms": events.get("frontend_shell_interactive", {}).get("elapsed_ms"),
            "native_window_ms": events.get("native_window_shown", {}).get("elapsed_ms"),
            "launch_request_to_http_bound_ms": _elapsed_ms(launch_request_perf_ns, events.get("http_bound", {})),
            "peak_sampled_process_tree_rss_bytes": int(peak_rss),
            "peak_sampled_process_tree_private_bytes": int(peak_private),
            "process_tree_cpu_seconds": tree_cpu,
            "process_tree_read_bytes": latest_read_bytes,
            "process_tree_write_bytes": latest_write_bytes,
            "process_tree_thread_count": max(
                (int(sample["process_tree_thread_count"]) for sample in process_samples),
                default=0,
            ),
            "launch_to_exit_seconds": round((time.perf_counter_ns() - launch_request_perf_ns) / 1_000_000_000, 4),
            "shutdown_seconds": round(shutdown_seconds, 4) if shutdown_seconds is not None else None,
            "process_sample_count": len(process_samples),
        }
        result = {
            "run_id": run_id,
            "classification": "warmup" if is_warmup else ("first_observation" if run_number <= args.first_observation_count else "warm"),
            "success": failure is None and _REQUIRED_EVENTS.issubset(events),
            "error": failure,
            "first_operation_observed": "first_backend_operation_success" in events,
            "first_operation_wait_timed_out": first_operation_wait_timed_out,
            "quit_requested": quit_requested,
            "exit_code": proc.returncode,
            "remaining_process_ids": remaining,
            "trace_events": events,
            "process_samples": process_samples,
            "metrics": metrics,
        }
        results.append(result)
        if failure:
            print(f"Run {run_number}: {failure}", file=sys.stderr, flush=True)
        elif not is_warmup:
            print(
                f"Run {run_number}/{run_count}: shell={metrics['launch_request_to_shell_ms']} ms, "
                f"capabilities={metrics['launch_request_to_capabilities_ms']} ms, "
                f"first_api={metrics['launch_request_to_first_operation_ms']} ms",
                flush=True,
            )
        if remaining:
            break

    measured = [r for r in results if r["classification"] in {"first_observation", "warm"}]

    def summarize_group(group: list[dict[str, Any]]) -> dict[str, Any]:
        successful = [run for run in group if run["success"]]

        def values(metric: str) -> list[float]:
            return [float(run["metrics"][metric]) for run in successful if run["metrics"][metric] is not None]

        return {
            "requested_runs": len(group),
            "startup_successes": len(successful),
            "startup_failures": len(group) - len(successful),
            "first_operations_observed": sum(1 for run in group if run["first_operation_observed"]),
            "launch_request_to_shell_ms": _summarize(values("launch_request_to_shell_ms")),
            "launch_request_to_native_first_paint_ms": _summarize(values("launch_request_to_native_first_paint_ms")),
            "process_create_return_to_shell_ms": _summarize(values("process_create_return_to_shell_ms")),
            "launch_request_to_capabilities_ms": _summarize(values("launch_request_to_capabilities_ms")),
            "launch_request_to_first_operation_ms": _summarize(values("launch_request_to_first_operation_ms")),
            "peak_sampled_process_tree_working_set_bytes": _summarize(values("peak_sampled_process_tree_rss_bytes")),
            "peak_sampled_process_tree_private_bytes": _summarize(values("peak_sampled_process_tree_private_bytes")),
            "process_tree_cpu_seconds": _summarize(values("process_tree_cpu_seconds")),
            "process_tree_read_bytes": _summarize(values("process_tree_read_bytes")),
            "process_tree_write_bytes": _summarize(values("process_tree_write_bytes")),
            "process_tree_thread_count": _summarize(values("process_tree_thread_count")),
            "shutdown_seconds": _summarize(values("shutdown_seconds")),
        }

    summary = {
        "first_observation": summarize_group([run for run in measured if run["classification"] == "first_observation"]),
        "warm": summarize_group([run for run in measured if run["classification"] == "warm"]),
    }
    report = {
        "schema_version": 1,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "exe_name": exe.name,
        "exe_sha256": exe_sha256,
        "build_mode": "hybrid-nuitka",
        "environment": {
            "machine_model": _machine_model(),
            "architecture": platform.machine(),
            "processor": platform.processor(),
            "os": platform.platform(),
            "python": sys.version.split()[0],
            "webview2_runtime": _webview2_runtime_version(),
            "defender_enabled": _defender_state(),
            "active_power_scheme": _active_power_scheme(),
            "sample_interval_ms": round(args.sample_interval * 1000),
            "peak_memory_is_sampled": True,
            "clock_note": "Python perf_counter_ns uses QPC on supported Windows versions; native QPC ticks are converted using each event's recorded frequency.",
        },
        "requested_runs": {
            "measured": run_count,
            "warmup": args.warmup,
            "first_observation_count": args.first_observation_count,
            "cold_startup_measured": False,
            "cold_startup_note": "Cold startup requires an isolated reboot/reset procedure; this harness does not classify warm relaunches as cold.",
        },
        "summary": summary,
        "runs": results,
    }
    report_path = output / "startup-benchmark.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True, help="Installed or staged FirewallMigrationTool.exe")
    parser.add_argument("--output", type=Path, required=True, help="New or existing report directory")
    parser.add_argument("--runs", type=int, default=31, help="Measured runs; defaults to one first observation plus 30 warm relaunches")
    parser.add_argument("--warmup", type=int, default=1)
    parser.add_argument("--first-observation-count", type=int, default=1, help="Keep initial measured observations separate from later warm relaunches")
    parser.add_argument("--first-operation-timeout", type=float, default=0, help="Keep the app open for this many seconds so a user or test driver can perform one API-backed action")
    parser.add_argument("--startup-timeout", type=float, default=90)
    parser.add_argument("--close-timeout", type=float, default=15)
    parser.add_argument("--sample-interval", type=float, default=0.05)
    args = parser.parse_args()
    if min(args.runs, args.startup_timeout, args.close_timeout, args.sample_interval) <= 0 or min(args.warmup, args.first_observation_count) < 0 or args.first_operation_timeout < 0:
        parser.error("timeouts and sample interval must be positive; run counts must be nonnegative")
    if args.first_observation_count > args.runs:
        parser.error("--first-observation-count cannot exceed --runs")
    report = run_benchmark(args)
    print(json.dumps({"report": str(args.output.resolve() / "startup-benchmark.json"), "summary": report["summary"]}, indent=2))
    return 0 if all(r["success"] for r in report["runs"] if r["classification"] != "warmup") else 1


if __name__ == "__main__":
    raise SystemExit(main())
