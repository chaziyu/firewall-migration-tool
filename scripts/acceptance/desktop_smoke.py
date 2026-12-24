"""Minimal packaged desktop acceptance smoke test.

Verifies:
1. Silent installer installation into an isolated directory
2. Native / Nuitka .pyd module verification in the installed backend
3. Launcher startup, WebView2 initialization, backend IPC responsiveness,
   frontend rendering, and clean application shutdown via startup trace
4. One synthetic FortiGate configuration preview against the installed backend
5. Clean uninstallation and temp directory cleanup
"""

from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
from http.cookiejar import CookieJar
import io
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.build.build_nuitka_modules import verify_frozen_backend
from scripts.release.validate_release import read_project_version


WM_COMMAND = 0x0111
IDM_TRAY_EXIT = 40002


def _default_installer() -> Path:
    version = read_project_version(ROOT)
    return ROOT / "installer" / f"FirewallMigrationTool-Setup-{version}.exe"


def _post_close_to_pid(pid: int) -> bool:
    user32 = ctypes.windll.user32
    enum_windows_proc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    posted = False

    def _callback(hwnd: int, _lparam: int) -> bool:
        nonlocal posted
        window_pid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(window_pid))
        if window_pid.value == pid and user32.IsWindowVisible(hwnd):
            user32.SendMessageTimeoutW(hwnd, WM_COMMAND, IDM_TRAY_EXIT, 0, 0x0002, 2000, None)
            posted = True
            return False
        return True

    user32.EnumWindows(enum_windows_proc(_callback), 0)
    return posted


def _read_trace_events(trace_dir: Path) -> set[str]:
    events: set[str] = set()
    for trace_file in trace_dir.rglob("*.jsonl"):
        for line in trace_file.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                payload = json.loads(line)
            except json.JSONDecodeError:
                continue
            event = payload.get("event")
            if isinstance(event, str):
                events.add(event)
    return events


def _verify_launcher_and_webview(install_dir: Path, trace_dir: Path, timeout_s: float) -> None:
    exe = install_dir / "FirewallMigrationTool.exe"
    if not exe.is_file():
        raise FileNotFoundError(f"Installed launcher missing: {exe}")

    env = os.environ.copy()
    env["FWMIGRATE_STARTUP_TRACE_DIR"] = str(trace_dir)
    proc = subprocess.Popen([str(exe)], cwd=install_dir, env=env)
    required_startup = {
        "native_window_shown",
        "native_first_paint",
        "webview_environment_ready",
        "webview_controller_ready",
        "webview_bridge_ready",
        "backend_http_bound",
        "authenticated_api_ready",
        "frontend_shell_interactive",
    }
    try:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(f"Launcher exited prematurely with code {proc.returncode}")
            events = _read_trace_events(trace_dir)
            if required_startup.issubset(events):
                break
            time.sleep(0.25)
        else:
            events = _read_trace_events(trace_dir)
            missing = sorted(required_startup - events)
            raise RuntimeError(f"Timed out waiting for startup/WebView2 events: {missing}")

        if not _post_close_to_pid(proc.pid):
            proc.terminate()
        exit_code = proc.wait(timeout=20)
        if exit_code != 0:
            raise RuntimeError(f"Launcher did not exit cleanly (exit code {exit_code})")
    except Exception:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        raise

    shutdown_events = _read_trace_events(trace_dir)
    for expected in ("webview_exit_handler_removed", "webview_profile_cleanup_complete"):
        if expected not in shutdown_events:
            raise RuntimeError(f"Missing clean shutdown trace event: {expected}")


def _verify_synthetic_preview(install_dir: Path, timeout_s: float) -> None:
    server_exe = install_dir / "backend/fwmigrate-server.exe"
    frontend_dist = install_dir / "frontend_dist"
    if not server_exe.is_file():
        raise FileNotFoundError(f"Installed backend server missing: {server_exe}")
    if not (frontend_dist / "index.html").is_file():
        raise FileNotFoundError(f"Installed frontend_dist/index.html missing in {install_dir}")

    token = secrets.token_hex(32)
    env = os.environ.copy()
    env["FWMIGRATE_DESKTOP_TOKEN"] = token
    env["FWMIGRATE_FRONTEND_DIST_DIR"] = str(frontend_dist)
    proc = subprocess.Popen(
        [
            str(server_exe),
            "--ready-stdout",
        ],
        cwd=install_dir,
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout is not None
        client = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))
        ready_url = None
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            line = proc.stdout.readline()
            if not line:
                if proc.poll() is not None:
                    stderr = proc.stderr.read() if proc.stderr else ""
                    raise RuntimeError(f"Backend server exited early ({proc.returncode}): {stderr}")
                continue
            if line.startswith("READY "):
                ready_url = line.removeprefix("READY ").strip()
                break
        if not ready_url:
            raise RuntimeError("Backend server did not emit READY URL within timeout")

        fixture = (ROOT / "tests/fixtures/example_fortigate.conf").read_bytes()
        boundary = "fwmigrate-desktop-smoke"
        multipart = (
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"source_vendor\"\r\n\r\nauto\r\n"
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"sample.conf\"\r\n"
            "Content-Type: text/plain\r\n\r\n"
        ).encode("utf-8") + fixture + f"\r\n--{boundary}--\r\n".encode("utf-8")
        req = urllib.request.Request(
            ready_url.rstrip("/") + "/api/preview",
            data=multipart,
            method="POST",
            headers={
                "Content-Type": f"multipart/form-data; boundary={boundary}",
                "X-Desktop-Token": token,
            },
        )
        with client.open(req, timeout=45) as resp:
            payload = json.load(resp)
        if payload.get("success") is not True or payload.get("vendor") != "fortigate":
            raise RuntimeError(f"Synthetic preview failed: {payload}")
        export_body = json.dumps({
            "source_vendor": "fortigate", "source_digest": payload["source_digest"],
            "evidence_id": payload["evidence_id"], "source_name": "sample.conf", "excel_profile": "fast",
        }).encode("utf-8")
        export_url = ready_url.rstrip("/") + "/api/extract/excel"
        for supplied_token, authorized in (("invalid", False), (token, True)):
            export_req = urllib.request.Request(export_url, data=export_body, method="POST", headers={
                "Content-Type": "application/json", "X-Desktop-Token": supplied_token,
            })
            try:
                with client.open(export_req, timeout=45) as response:
                    if not authorized:
                        raise RuntimeError("Desktop export accepted an invalid token")
                    with zipfile.ZipFile(io.BytesIO(response.read())) as workbook:
                        if "xl/workbook.xml" not in workbook.namelist() or workbook.testzip() is not None:
                            raise RuntimeError("Synthetic Excel export is invalid")
            except urllib.error.HTTPError as exc:
                if authorized or exc.code != 403:
                    raise
    finally:
        if proc.stdin:
            try:
                proc.stdin.close()
            except OSError:
                pass
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def run_desktop_smoke(installer: Path, *, timeout_s: float = 60.0) -> None:
    if not installer.is_file():
        raise FileNotFoundError(f"Installer not found: {installer}")

    temp_root = Path(tempfile.mkdtemp(prefix="fwmigrate-desktop-smoke-"))
    install_dir = temp_root / "app"
    trace_dir = temp_root / "traces"
    trace_dir.mkdir(parents=True, exist_ok=True)
    try:
        install_proc = subprocess.run(
            [
                str(installer),
                "/VERYSILENT",
                "/SUPPRESSMSGBOXES",
                "/NORESTART",
                "/CURRENTUSER",
                f"/DIR={install_dir}",
            ],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        if install_proc.returncode != 0:
            raise RuntimeError(
                f"Installer failed ({install_proc.returncode}): {install_proc.stdout}\n{install_proc.stderr}"
            )

        verify_frozen_backend(install_dir / "backend")
        _verify_launcher_and_webview(install_dir, trace_dir, timeout_s)
        _verify_synthetic_preview(install_dir, timeout_s)
        print(f"Desktop smoke acceptance passed for {installer.name}.")
    finally:
        uninstaller = install_dir / "unins000.exe"
        if uninstaller.is_file():
            subprocess.run(
                [str(uninstaller), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"],
                capture_output=True,
                timeout=60,
                check=False,
            )
        shutil.rmtree(temp_root, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--installer", type=Path, default=_default_installer())
    parser.add_argument("--timeout", type=float, default=60.0)
    args = parser.parse_args(argv)
    run_desktop_smoke(args.installer, timeout_s=args.timeout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
