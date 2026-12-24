"""Repeat-upload and workspace-reset stress test against a running local server.

Usage:
    python scripts/browser/stress_upload.py --file path/to/config.conf --runs 20
    python scripts/browser/stress_upload.py --dir path/to/configs/ --runs 20
"""

from __future__ import annotations

import argparse
import random
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

DEFAULT_CONFIG_EXTENSIONS = (".conf", ".cfg", ".xml")


def _parse_extensions(raw: str | None) -> tuple[str, ...]:
    """Parse a comma-separated extension list into normalized lowercase suffixes."""
    if raw is None or not raw.strip():
        return DEFAULT_CONFIG_EXTENSIONS
    seen: dict[str, None] = {}
    for part in raw.split(","):
        cleaned = part.strip().lower()
        if not cleaned:
            continue
        if not cleaned.startswith("."):
            cleaned = f".{cleaned}"
        seen.setdefault(cleaned, None)
    if not seen:
        raise SystemExit("--extensions must specify at least one file extension.")
    return tuple(seen)


def _resolve_config_files(
    target: Path,
    *,
    recursive: bool = False,
    extensions: tuple[str, ...] = DEFAULT_CONFIG_EXTENSIONS,
) -> list[Path]:
    """Return a deterministic list of config files from a single file or folder."""
    if target.is_file():
        return [target]
    if target.is_dir():
        ext_set = {ext.lower() for ext in extensions}
        candidates = target.rglob("*") if recursive else target.iterdir()
        matched = [
            path
            for path in candidates
            if path.is_file() and path.suffix.lower() in ext_set
        ]
        matched.sort(key=lambda path: (str(path.relative_to(target)).lower(),))
        if not matched:
            raise SystemExit(
                f"No config files ({', '.join(extensions)}) found in folder: {target}"
            )
        return matched
    raise SystemExit(f"Config file or folder not found: {target}")


def _build_run_schedule(
    files: list[Path],
    runs: int,
    *,
    shuffle: bool = False,
    rng: random.Random | None = None,
) -> list[Path]:
    """Build a per-run file schedule, avoiding consecutive duplicates when possible."""
    if not files:
        raise ValueError("files must not be empty")
    if runs < 1:
        raise ValueError("runs must be at least 1")
    if not shuffle:
        return [files[i % len(files)] for i in range(runs)]

    chooser = rng or random.Random()
    schedule: list[Path] = []
    while len(schedule) < runs:
        batch = list(files)
        chooser.shuffle(batch)
        if len(batch) > 1 and schedule and batch[0] == schedule[-1]:
            batch[0], batch[1] = batch[1], batch[0]
        schedule.extend(batch)
    return schedule[:runs]


def _check_server_reachable(url: str) -> None:
    """Ensure the local server responds before launching Playwright."""
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            if resp.status >= 500:
                raise SystemExit(f"Server at {url} returned HTTP {resp.status}.")
    except urllib.error.URLError as exc:
        raise SystemExit(
            f"Could not reach {url} ({exc.reason}). Start the local server first (e.g. Start Local.bat)."
        ) from exc


def _find_server_memory_mb(port: int) -> float | None:
    """Return WorkingSet64 in MB for the process listening on `port` on Windows."""
    if sys.platform != "win32":
        return None
    ps_cmd = (
        f"$c = Get-NetTCPConnection -LocalPort {port} -State Listen -ErrorAction SilentlyContinue "
        "| Select-Object -First 1; "
        "if ($c) { (Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue).WorkingSet64 }"
    )
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        raw = result.stdout.strip()
        if raw.isdigit():
            return int(raw) / (1024 * 1024)
    except (OSError, subprocess.SubprocessError):
        return None
    return None


def _browser_js_heap_mb(page: Any) -> float | None:
    """Return Chromium JS heap usage in MB if `performance.memory` is available."""
    try:
        used_bytes = page.evaluate(
            "() => (window.performance && window.performance.memory) "
            "? window.performance.memory.usedJSHeapSize : null"
        )
        if isinstance(used_bytes, (int, float)) and used_bytes > 0:
            return float(used_bytes) / (1024 * 1024)
    except Exception:
        return None
    return None


def _format_mb(value: float | None) -> str:
    return f"{value:7.1f} MB" if value is not None else "       n/a"


def _format_error_summary(text: str, max_len: int = 80) -> str:
    collapsed = " ".join(text.split())
    if len(collapsed) <= max_len:
        return collapsed
    return f"{collapsed[: max_len - 3]}..."


def _summarize(label: str, values: list[float]) -> str:
    if not values:
        return f"{label}: n/a"
    return (
        f"{label}: start={values[0]:.1f} MB, end={values[-1]:.1f} MB, "
        f"min={min(values):.1f} MB, max={max(values):.1f} MB"
    )


def run_stress_test(
    *,
    file_path: Path | None = None,
    files: list[Path] | None = None,
    source_dir: Path | None = None,
    shuffle: bool = False,
    fail_fast: bool = False,
    runs: int,
    url: str,
    timeout_ms: int,
    headed: bool,
    delay: float,
) -> int:
    """Execute `runs` upload -> load report -> Load new config cycles."""
    config_files = list(files) if files is not None else ([file_path] if file_path is not None else [])
    if not config_files:
        raise SystemExit("At least one config file is required.")
    for path in config_files:
        if not path.is_file():
            raise SystemExit(f"Config file not found: {path}")
    if runs < 1:
        raise SystemExit("--runs must be at least 1.")

    schedule = _build_run_schedule(config_files, runs, shuffle=shuffle)

    try:
        from playwright.sync_api import TimeoutError as PlaywrightTimeoutError
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise SystemExit(
            "Playwright is not installed. Install it with:\n"
            "  .venv\\Scripts\\python.exe -m pip install playwright\n"
            "  .venv\\Scripts\\python.exe -m playwright install chromium"
        ) from exc

    _check_server_reachable(url)
    parsed_url = urllib.parse.urlparse(url)
    port = parsed_url.port or (443 if parsed_url.scheme == "https" else 80)

    durations: list[float] = []
    js_heaps: list[float] = []
    server_mems: list[float] = []
    succeeded = 0
    failures: list[tuple[int, str, str]] = []

    print(f"Target URL : {url}")
    if len(config_files) == 1:
        only_file = config_files[0]
        print(f"Config file: {only_file} ({only_file.stat().st_size / 1024:.1f} KB)")
    else:
        if source_dir is not None:
            print(f"Config dir : {source_dir}")
        order_mode = "shuffled" if shuffle else "round-robin"
        print(f"Configs    : {len(config_files)} files ({order_mode})")
    print(f"Cycles     : {runs}")
    print("-" * 80)
    print(f"{'Run':>5} | {'Duration':>9} | {'JS Heap':>10} | {'Server RAM':>10} | Config")
    print("-" * 80)

    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=not headed,
            args=["--enable-precise-memory-info"],
        )
        context = browser.new_context()
        page = context.new_page()
        page.on("dialog", lambda dialog: dialog.accept())

        page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
        file_input = page.locator('input[type="file"]').first
        file_input.wait_for(state="attached", timeout=timeout_ms)

        load_new_btn = page.get_by_role("button", name="Load new config")
        error_alert = page.locator('.error-banner, .file-upload [role="alert"]').first
        remove_file_btn = page.get_by_role("button", name="Remove configuration file")
        outcome = load_new_btn.or_(error_alert)

        for idx, current_file in enumerate(schedule, start=1):
            t0 = time.perf_counter()
            file_input.set_input_files(str(current_file))
            try:
                outcome.wait_for(state="visible", timeout=timeout_ms)
                elapsed = time.perf_counter() - t0
                js_mb = _browser_js_heap_mb(page)
                srv_mb = _find_server_memory_mb(port)
                if js_mb is not None:
                    js_heaps.append(js_mb)
                if srv_mb is not None:
                    server_mems.append(srv_mb)

                if load_new_btn.is_visible():
                    succeeded += 1
                    durations.append(elapsed)
                    print(
                        f"{idx:>5} | {elapsed:7.2f} s | {_format_mb(js_mb)} | {_format_mb(srv_mb)} | {current_file.name}",
                        flush=True,
                    )
                    load_new_btn.click()
                    load_new_btn.wait_for(state="hidden", timeout=timeout_ms)
                    file_input.wait_for(state="attached", timeout=timeout_ms)
                else:
                    raw_err = error_alert.inner_text() if error_alert.is_visible() else "Upload failed"
                    err_msg = _format_error_summary(raw_err or "Upload failed")
                    failures.append((idx, current_file.name, err_msg))
                    print(
                        f"{idx:>5} | {elapsed:7.2f} s | {_format_mb(js_mb)} | {_format_mb(srv_mb)} | [ERROR] {current_file.name}: {err_msg}",
                        flush=True,
                    )
                    if fail_fast:
                        browser.close()
                        raise SystemExit(f"Run {idx} failed on {current_file.name}: {err_msg}")
                    if remove_file_btn.is_visible():
                        remove_file_btn.click()
                        error_alert.wait_for(state="hidden", timeout=timeout_ms)
                    else:
                        page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
                        file_input.wait_for(state="attached", timeout=timeout_ms)
            except PlaywrightTimeoutError:
                elapsed = time.perf_counter() - t0
                js_mb = _browser_js_heap_mb(page)
                srv_mb = _find_server_memory_mb(port)
                if js_mb is not None:
                    js_heaps.append(js_mb)
                if srv_mb is not None:
                    server_mems.append(srv_mb)
                err_msg = f"Timed out after {timeout_ms / 1000:.1f}s waiting for report or error"
                failures.append((idx, current_file.name, err_msg))
                print(
                    f"{idx:>5} | {elapsed:7.2f} s | {_format_mb(js_mb)} | {_format_mb(srv_mb)} | [TIMEOUT] {current_file.name}: {err_msg}",
                    flush=True,
                )
                if fail_fast:
                    browser.close()
                    raise SystemExit(f"Run {idx} timed out on {current_file.name}")
                page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
                file_input.wait_for(state="attached", timeout=timeout_ms)

            if delay > 0 and idx < runs:
                time.sleep(delay)

        browser.close()

    print("-" * 80)
    avg_part = f"avg {sum(durations) / len(durations):.2f}s/successful run" if durations else "no successful runs"
    print(f"Completed {runs} runs ({succeeded} succeeded, {len(failures)} failed; {avg_part}).")
    print(_summarize("Browser JS Heap", js_heaps))
    print(_summarize("Server RAM     ", server_mems))
    if failures:
        print("Failed configs:")
        seen_failures: dict[str, str] = {}
        for _, name, msg in failures:
            seen_failures.setdefault(name, msg)
        for name, msg in seen_failures.items():
            print(f"  - {name}: {msg}")
    return 0 if not failures else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Stress test repeated config upload and 'Load new config' reset using a file or folder of configs."
    )
    source_group = parser.add_mutually_exclusive_group(required=True)
    source_group.add_argument(
        "--file",
        type=Path,
        help="Path to a configuration file (or folder of configuration files) to upload.",
    )
    source_group.add_argument(
        "--dir",
        "--folder",
        dest="folder",
        type=Path,
        help="Path to a folder containing multiple configuration files to rotate through.",
    )
    parser.add_argument(
        "--recursive",
        action="store_true",
        help="Include subfolders when scanning a configuration folder.",
    )
    parser.add_argument(
        "--extensions",
        default=None,
        help="Comma-separated file extensions when scanning a folder (default: .conf,.cfg,.xml).",
    )
    parser.add_argument(
        "--shuffle",
        action="store_true",
        help="Randomize configuration order across runs (avoids consecutive repeats when >1 file).",
    )
    parser.add_argument(
        "--fail-fast",
        action="store_true",
        help="Stop immediately on the first upload/parse error or timeout.",
    )
    parser.add_argument("--runs", type=int, default=20, help="Number of upload/reset cycles (default: 20).")
    parser.add_argument("--url", default="http://127.0.0.1:5000/", help="Running local server URL.")
    parser.add_argument("--timeout-ms", type=int, default=90000, help="Per-step timeout in ms (default: 90000).")
    parser.add_argument("--headed", action="store_true", help="Show the browser window while running.")
    parser.add_argument("--delay", type=float, default=0.5, help="Pause in seconds between runs (default: 0.5).")
    args = parser.parse_args(argv)

    target = args.folder or args.file
    extensions = _parse_extensions(args.extensions)
    resolved_files = _resolve_config_files(
        target,
        recursive=args.recursive,
        extensions=extensions,
    )

    return run_stress_test(
        files=resolved_files,
        source_dir=target if target.is_dir() else None,
        shuffle=args.shuffle,
        fail_fast=args.fail_fast,
        runs=args.runs,
        url=args.url,
        timeout_ms=args.timeout_ms,
        headed=args.headed,
        delay=args.delay,
    )


if __name__ == "__main__":
    raise SystemExit(main())
