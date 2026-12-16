"""Compare the desktop WSGI servers over real loopback TCP connections.

Only synthetic capabilities requests and deterministic binary transfer data are
used. The report stores durations, sizes, statuses, connection counts, resource
samples, and content hashes; it never stores request or response bodies/tokens.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import platform
import queue
import secrets
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
from urllib.parse import urlsplit

import psutil


class _CountingHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, *, timeout: float) -> None:
        super().__init__(host, port, timeout=timeout)
        self.connections_opened = 0

    def connect(self) -> None:
        self.connections_opened += 1
        super().connect()


def _summary(values: list[float]) -> dict[str, float | int | None]:
    if not values:
        return {"count": 0, "p50": None, "p95": None}
    ordered = sorted(values)
    return {
        "count": len(ordered),
        "p50": statistics.median(ordered),
        "p95": ordered[math.ceil(len(ordered) * 0.95) - 1],
    }


def _read_response(
    connection: _CountingHTTPConnection,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    expected_status: int = 200,
    expected_version: int,
) -> tuple[float, int, bytes]:
    started = time.perf_counter()
    connection.request(method, path, body=body, headers=headers or {})
    response = connection.getresponse()
    payload = response.read()
    elapsed = time.perf_counter() - started
    if response.status != expected_status:
        raise RuntimeError(f"{method} {path} returned HTTP {response.status}, expected {expected_status}")
    if response.version != expected_version:
        raise RuntimeError(f"{method} {path} used HTTP/{response.version}, expected HTTP/{expected_version}")
    return elapsed, response.status, payload


def _wait_until_ready(
    process: subprocess.Popen[str],
    *,
    timeout: float,
    stderr_log: Any,
) -> tuple[str, float]:
    if process.stdout is None:
        raise RuntimeError("Desktop server stdout pipe is unavailable")
    lines: queue.Queue[str | None] = queue.Queue()

    def read_ready_line() -> None:
        try:
            lines.put(process.stdout.readline())
        except OSError:
            lines.put(None)

    threading.Thread(target=read_ready_line, name="desktop-http-ready", daemon=True).start()
    try:
        line = lines.get(timeout=timeout)
    except queue.Empty as exc:
        raise TimeoutError(f"Desktop server did not print READY within {timeout:g}s") from exc
    if not line or not line.startswith("READY http://127.0.0.1:"):
        stderr_log.flush()
        stderr_log.seek(0)
        details = stderr_log.read().strip()
        raise RuntimeError(f"Unexpected desktop server readiness output {line!r}. {details}")
    return line.strip().split(" ", 1)[1], time.perf_counter()


def _sample_resources(process: psutil.Process, current: dict[str, int]) -> None:
    rss = 0
    thread_count = 0
    cpu_seconds = 0.0
    try:
        processes = [process, *process.children(recursive=True)]
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        processes = [process]
    for item in processes:
        try:
            rss += item.memory_info().rss
            thread_count += item.num_threads()
            times = item.cpu_times()
            cpu_seconds += times.user + times.system
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    current["peak_rss_bytes"] = max(current["peak_rss_bytes"], rss)
    current["peak_thread_count"] = max(current["peak_thread_count"], thread_count)
    current["process_tree_cpu_seconds"] = max(
        current.get("process_tree_cpu_seconds", 0.0),
        cpu_seconds,
    )


def _run_server_case(
    *,
    repo_root: Path,
    backend: str,
    threads: int | None,
    repeat: int,
    warmup: int,
    concurrency: int,
    concurrent_requests: int,
    transfer_bytes: int,
    startup_timeout: float,
    close_timeout: float,
) -> dict[str, Any]:
    expected_version = 11 if backend == "waitress" else 10
    token = secrets.token_hex(32)
    capability_headers = {"X-Desktop-Token": token}
    resource_max = {"peak_rss_bytes": 0, "peak_thread_count": 0}
    result: dict[str, Any] = {
        "server": backend,
        "threads": threads,
        "expected_http_version": expected_version,
        "payload_bytes": transfer_bytes,
    }

    with tempfile.TemporaryDirectory(prefix="fwmigrate-http-bench-") as temp_name:
        temp_dir = Path(temp_name)
        (temp_dir / "index.html").write_text("synthetic desktop benchmark shell", encoding="utf-8")
        stderr_log = tempfile.TemporaryFile(mode="w+t", encoding="utf-8")
        env = os.environ.copy()
        env["FWMIGRATE_WEB_MODE"] = "local"
        env["FWMIGRATE_DESKTOP_TOKEN"] = token
        env["FWMIGRATE_DESKTOP_HTTP_SERVER"] = backend
        env["FWMIGRATE_DESKTOP_HTTP_THREADS"] = str(threads or 4)
        env["FWMIGRATE_FRONTEND_DIST_DIR"] = str(temp_dir)
        python_paths = [str(repo_root / "src"), str(repo_root)]
        if env.get("PYTHONPATH"):
            python_paths.append(env["PYTHONPATH"])
        env["PYTHONPATH"] = os.pathsep.join(python_paths)
        started = time.perf_counter()
        process = subprocess.Popen(
            [sys.executable, str(repo_root / "scripts" / "desktop_server.py"), "--port", "0", "--ready-stdout"],
            cwd=repo_root,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=stderr_log,
            text=True,
            bufsize=1,
        )
        server_process = psutil.Process(process.pid)
        shutdown_seconds: float | None = None
        stop_resource_sampling = threading.Event()

        def sample_resources_until_stopped() -> None:
            while not stop_resource_sampling.wait(0.01):
                _sample_resources(server_process, resource_max)

        resource_sampler = threading.Thread(
            target=sample_resources_until_stopped,
            name="desktop-http-resources",
            daemon=True,
        )
        resource_sampler.start()
        cpu_seconds_at_end: float | None = None
        try:
            url, ready_at = _wait_until_ready(process, timeout=startup_timeout, stderr_log=stderr_log)
            parsed = urlsplit(url)
            if parsed.hostname != "127.0.0.1" or parsed.port is None:
                raise RuntimeError(f"Desktop server returned a non-loopback URL: {url!r}")
            result["ready_seconds"] = ready_at - started

            first_connection = _CountingHTTPConnection(parsed.hostname, parsed.port, timeout=10)
            try:
                first_api_seconds, _, first_api_body = _read_response(
                    first_connection,
                    "GET",
                    "/api/capabilities",
                    headers=capability_headers,
                    expected_status=200,
                    expected_version=expected_version,
                )
                if b"live_device_access" not in first_api_body:
                    raise RuntimeError("Capabilities response did not contain the expected feature field")
                result["first_capabilities_seconds"] = first_api_seconds
            finally:
                first_connection.close()

            persistent_connection = _CountingHTTPConnection(parsed.hostname, parsed.port, timeout=10)
            persistent_samples: list[float] = []
            try:
                for _ in range(warmup):
                    _read_response(
                        persistent_connection,
                        "GET",
                        "/api/capabilities",
                        headers=capability_headers,
                        expected_status=200,
                        expected_version=expected_version,
                    )
                # Count a keep-alive socket created during warm-up if it also
                # served the measured requests; closed HTTP/1.0 sockets do not.
                persistent_connection.connections_opened = int(persistent_connection.sock is not None)
                for _ in range(repeat):
                    elapsed, _, _ = _read_response(
                        persistent_connection,
                        "GET",
                        "/api/capabilities",
                        headers=capability_headers,
                        expected_status=200,
                        expected_version=expected_version,
                    )
                    persistent_samples.append(elapsed)
                    _sample_resources(server_process, resource_max)
                persistent_connections = persistent_connection.connections_opened
            finally:
                persistent_connection.close()
            result["persistent_requests"] = {
                "request_count": repeat,
                "tcp_connections_opened": persistent_connections,
                "latency_seconds": _summary(persistent_samples),
            }

            fresh_samples: list[float] = []
            fresh_connections = 0
            for _ in range(repeat):
                connection = _CountingHTTPConnection(parsed.hostname, parsed.port, timeout=10)
                try:
                    elapsed, _, _ = _read_response(
                        connection,
                        "GET",
                        "/api/capabilities",
                        headers=capability_headers,
                        expected_status=200,
                        expected_version=expected_version,
                    )
                    fresh_samples.append(elapsed)
                    fresh_connections += connection.connections_opened
                finally:
                    connection.close()
                _sample_resources(server_process, resource_max)
            result["fresh_connection_requests"] = {
                "request_count": repeat,
                "tcp_connections_opened": fresh_connections,
                "latency_seconds": _summary(fresh_samples),
            }

            def concurrent_worker() -> tuple[list[float], int]:
                connection = _CountingHTTPConnection(parsed.hostname, parsed.port, timeout=10)
                samples: list[float] = []
                try:
                    for _ in range(concurrent_requests):
                        elapsed, _, _ = _read_response(
                            connection,
                            "GET",
                            "/api/capabilities",
                            headers=capability_headers,
                            expected_status=200,
                            expected_version=expected_version,
                        )
                        samples.append(elapsed)
                    return samples, connection.connections_opened
                finally:
                    connection.close()

            started_concurrent = time.perf_counter()
            with ThreadPoolExecutor(max_workers=concurrency) as executor:
                concurrent_results = list(executor.map(lambda _index: concurrent_worker(), range(concurrency)))
            concurrency_wall = time.perf_counter() - started_concurrent
            concurrent_samples = [elapsed for samples, _ in concurrent_results for elapsed in samples]
            concurrent_connections = sum(count for _, count in concurrent_results)
            _sample_resources(server_process, resource_max)
            result["concurrent_requests"] = {
                "request_count": len(concurrent_samples),
                "concurrency": concurrency,
                "tcp_connections_opened": concurrent_connections,
                "wall_seconds": concurrency_wall,
                "latency_seconds": _summary(concurrent_samples),
            }

            payload = bytes(index % 251 for index in range(transfer_bytes))
            payload_sha256 = hashlib.sha256(payload).hexdigest()
            upload_samples: list[float] = []
            download_samples: list[float] = []
            transfer_connections = 0
            for _ in range(3):
                connection = _CountingHTTPConnection(parsed.hostname, parsed.port, timeout=30)
                transfer_token: str | None = None
                origin = f"http://{parsed.netloc}"
                try:
                    upload_seconds, _, receipt_body = _read_response(
                        connection,
                        "POST",
                        "/_desktop_transfer/register",
                        headers={
                            **capability_headers,
                            "Origin": origin,
                            "Content-Type": "application/octet-stream",
                        },
                        body=payload,
                        expected_status=201,
                        expected_version=expected_version,
                    )
                    receipt = json.loads(receipt_body)
                    transfer_token = receipt["token"]
                    if receipt.get("size") != transfer_bytes:
                        raise RuntimeError("Desktop transfer registration returned an unexpected size")

                    download_seconds, _, downloaded = _read_response(
                        connection,
                        "GET",
                        f"/_desktop_transfer/{transfer_token}",
                        headers=capability_headers,
                        expected_status=200,
                        expected_version=expected_version,
                    )
                    transfer_token = None
                    if len(downloaded) != transfer_bytes or hashlib.sha256(downloaded).hexdigest() != payload_sha256:
                        raise RuntimeError("Desktop transfer download did not match its synthetic upload")
                    upload_samples.append(upload_seconds)
                    download_samples.append(download_seconds)
                    transfer_connections += connection.connections_opened
                finally:
                    if transfer_token is not None:
                        try:
                            _read_response(
                                connection,
                                "DELETE",
                                f"/_desktop_transfer/{transfer_token}",
                                headers=capability_headers,
                                expected_status=204,
                                expected_version=expected_version,
                            )
                        except Exception:
                            pass
                    connection.close()
                _sample_resources(server_process, resource_max)
            result["large_transfer"] = {
                "repeat": len(upload_samples),
                "payload_bytes": transfer_bytes,
                "payload_sha256": payload_sha256,
                "content_equal": True,
                "tcp_connections_opened": transfer_connections,
                "upload_seconds": _summary(upload_samples),
                "download_seconds": _summary(download_samples),
            }
            _sample_resources(server_process, resource_max)
            cpu_seconds_at_end = resource_max["process_tree_cpu_seconds"]
        finally:
            close_started = time.perf_counter()
            if process.poll() is None and process.stdin is not None:
                process.stdin.close()
                try:
                    process.wait(timeout=close_timeout)
                except subprocess.TimeoutExpired:
                    process.terminate()
                    try:
                        process.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=3)
            shutdown_seconds = time.perf_counter() - close_started
            result["shutdown_seconds"] = shutdown_seconds
            result["exit_code"] = process.returncode
            stop_resource_sampling.set()
            resource_sampler.join(timeout=1)
            result["process_resources"] = {
                "sampled_peak_process_tree_rss_bytes": resource_max["peak_rss_bytes"],
                "sampled_peak_process_tree_thread_count": resource_max["peak_thread_count"],
                "process_tree_cpu_seconds_at_end": cpu_seconds_at_end,
            }
            if process.poll() is None:
                raise RuntimeError(f"{backend} desktop server did not stop")
            if process.returncode != 0:
                stderr_log.flush()
                stderr_log.seek(0)
                details = stderr_log.read().strip()
                raise RuntimeError(f"{backend} desktop server exited {process.returncode}: {details}")
            stderr_log.close()

    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--servers", nargs="+", choices=("wsgiref", "waitress"), default=("wsgiref", "waitress"))
    parser.add_argument("--waitress-threads", nargs="+", type=int, default=(2, 4, 8))
    parser.add_argument("--repeat", type=int, default=30)
    parser.add_argument("--warmup", type=int, default=3)
    parser.add_argument("--concurrency", type=int, default=4)
    parser.add_argument("--concurrent-requests", type=int, default=10)
    parser.add_argument("--transfer-mb", type=int, default=8)
    parser.add_argument("--startup-timeout", type=float, default=60)
    parser.add_argument("--close-timeout", type=float, default=15)
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("benchmarks/performance/phase2-http-transport.json"),
    )
    args = parser.parse_args()
    if min(args.repeat, args.concurrency, args.concurrent_requests, args.transfer_mb) <= 0:
        parser.error("repeat, concurrency, concurrent-requests, and transfer-mb must be positive")
    if args.warmup < 0 or any(not 1 <= count <= 32 for count in args.waitress_threads):
        parser.error("warmup must be nonnegative and waitress thread counts must be from 1 to 32")
    if args.transfer_mb * 1024 * 1024 > 100 * 1024 * 1024:
        parser.error("transfer-mb must not exceed the desktop transfer limit of 100 MiB")
    if args.output.exists():
        parser.error(f"output already exists; choose a new file to preserve it: {args.output}")

    repo_root = Path(__file__).resolve().parents[2]
    server_cases: list[tuple[str, int | None]] = []
    if "wsgiref" in args.servers:
        server_cases.append(("wsgiref", None))
    if "waitress" in args.servers:
        server_cases.extend(("waitress", count) for count in args.waitress_threads)

    results = []
    for backend, threads in server_cases:
        label = f"{backend}" if threads is None else f"{backend} threads={threads}"
        print(f"Benchmarking {label}...", flush=True)
        results.append(
            _run_server_case(
                repo_root=repo_root,
                backend=backend,
                threads=threads,
                repeat=args.repeat,
                warmup=args.warmup,
                concurrency=args.concurrency,
                concurrent_requests=args.concurrent_requests,
                transfer_bytes=args.transfer_mb * 1024 * 1024,
                startup_timeout=args.startup_timeout,
                close_timeout=args.close_timeout,
            )
        )

    try:
        from importlib.metadata import version

        waitress_version = version("waitress")
    except Exception:
        waitress_version = None
    report = {
        "schema_version": 1,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "python": sys.version.split()[0],
            "os": platform.platform(),
            "machine": platform.machine(),
            "cpu_count": os.cpu_count(),
            "waitress_version": waitress_version,
            "transport_scope": "loopback TCP, in-process Flask app in a child server process",
            "request_body_source": "deterministic synthetic bytes",
        },
        "settings": {
            "repeat": args.repeat,
            "warmup": args.warmup,
            "concurrency": args.concurrency,
            "concurrent_requests_per_worker": args.concurrent_requests,
            "transfer_bytes": args.transfer_mb * 1024 * 1024,
        },
        "results": results,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {args.output.resolve()}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
