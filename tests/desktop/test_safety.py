"""Desktop access-control, transfer-integrity, and resource-lifecycle tests."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import threading
import time
import zipfile

import pytest

from fwmigrate.infrastructure.artifact_storage import ArtifactStorageBudget, BoundedArtifactFile
from fwmigrate.web_asgi import create_asgi_app
from scripts.desktop_runtime.file_store import (
    MAX_DESKTOP_SAVE_BYTES,
    _DesktopOpenFileStore,
    _DesktopTransferStore,
)
from scripts.desktop_runtime.middleware import _LazyDesktopASGI
from tests.desktop.test_runtime import (
    AUTH_HEADERS,
    AUTH_TOKEN,
    REPO_ROOT,
    UPLOAD_CASES,
    make_desktop_client,
    make_tsf_bytes,
    run_upload_case,
    start_desktop_backend,
)
from tests.support.conversion import FIXTURES, FG_VALID_MAPPINGS

DIRECT = {**AUTH_HEADERS, "Origin": "http://localhost", "X-Desktop-Transfer": "1"}
FG_CONVERSION_FIXTURE = FIXTURES / "fortigate/palo_alto_mvp.conf"


class _ProcessMonitor:
    """Track only the isolated host/backend process tree and profile WebView2 processes."""

    def __init__(self, root_pid: int, profile_dir: Path | None = None) -> None:
        import psutil

        self._psutil = psutil
        self._root_pid = root_pid
        self._profile = str(profile_dir).lower() if profile_dir is not None else ""
        self._stop = threading.Event()
        self._seen: dict[int, float] = {}
        self._peak_rss = 0
        self._thread = threading.Thread(target=self._sample_loop, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _sample_once(self) -> None:
        psutil = self._psutil
        processes: dict[int, object] = {}
        try:
            root = psutil.Process(self._root_pid)
            for proc in (root, *root.children(recursive=True)):
                processes[proc.pid] = proc
        except psutil.Error:
            pass
        if self._profile:
            for proc in psutil.process_iter(["name", "cmdline"]):
                try:
                    name = (proc.info["name"] or "").lower()
                    if name == "msedgewebview2.exe" and any(
                        self._profile in arg.lower() for arg in (proc.info["cmdline"] or [])
                    ):
                        processes[proc.pid] = proc
                except psutil.Error:
                    pass
        total_rss = 0
        for proc in processes.values():
            try:
                self._seen[proc.pid] = proc.create_time()
                total_rss += proc.memory_info().rss
            except psutil.Error:
                pass
        self._peak_rss = max(self._peak_rss, total_rss)

    def _sample_loop(self) -> None:
        while not self._stop.is_set():
            self._sample_once()
            self._stop.wait(0.2)

    def stop(self, timeout_s: float = 10.0) -> dict[str, object]:
        self._stop.set()
        self._thread.join(timeout=timeout_s)
        psutil = self._psutil
        remaining: list[int] = []
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            remaining = []
            for pid, created in self._seen.items():
                try:
                    proc = psutil.Process(pid)
                    if proc.create_time() == created and proc.is_running():
                        remaining.append(pid)
                except psutil.Error:
                    pass
            if not remaining:
                break
            time.sleep(0.2)
        return {
            "peak_working_set_bytes": self._peak_rss,
            "observed_processes": len(self._seen),
            "remaining_pids": remaining,
        }


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _locate_webview2_sdk() -> Path | None:
    env_sdk = os.environ.get("FWMIGRATE_WEBVIEW2_SDK", "").strip()
    if env_sdk:
        path = Path(env_sdk)
        if (path / "lib/net462/Microsoft.Web.WebView2.Core.dll").is_file():
            return path
    candidates = sorted((REPO_ROOT / ".tools/webview2").glob("Microsoft.Web.WebView2.*"))
    for candidate in reversed(candidates):
        if (candidate / "lib/net462/Microsoft.Web.WebView2.Core.dll").is_file():
            return candidate
    return None


@pytest.mark.parametrize("case_id", UPLOAD_CASES)
def test_config_upload_lifecycle(tmp_path: Path, case_id: str) -> None:
    """Upload, verify result, close/reset session, and confirm owned resources are released."""
    tsf_root = tmp_path / "tsf"
    tsf_root.mkdir()
    app = create_asgi_app(config={"TESTING": True, "WEB_MODE": "local", "TSF_SESSIONS_DIR": str(tsf_root)})
    store = _DesktopTransferStore()
    client = make_desktop_client(app, store, tmp_path)
    ext = app.state.host_app.extensions
    budget = ext["artifact_storage_budget"]
    try:
        cycles = 2 if case_id == "tsf" else 1
        for _ in range(cycles):
            result = run_upload_case(client, case_id, tmp_path, AUTH_HEADERS)
            if result["kind"] == "fmc_backup":
                backup_id = str(result["backup_id"])
                assert client.delete(f"/api/fmc-backup/{backup_id}", headers=AUTH_HEADERS).status_code == 200
                invalid = client.post(
                    "/api/fmc-backup/section",
                    headers=AUTH_HEADERS,
                    json={"backup_id": backup_id, "section": "policies"},
                )
                assert invalid.status_code == 400
            elif result["kind"] == "tsf":
                session_id = str(result["session_id"])
                assert client.delete(f"/api/tsf/session/{session_id}", headers=AUTH_HEADERS).status_code == 200
                assert client.get(f"/api/tsf/status?session_id={session_id}", headers=AUTH_HEADERS).status_code == 404
                assert session_id not in ext["tsf_active_sessions"]
                assert not list(tsf_root.iterdir())
        assert budget.reserved_bytes == 0
        assert not list(Path(store._temp_dir.name).iterdir())
    finally:
        if "fmc_backup_workspace" in ext:
            ext["fmc_backup_workspace"].clear()
        if "tsf_cleanup_all" in ext:
            ext["tsf_cleanup_all"]()


def test_desktop_transfer_safety(tmp_path: Path) -> None:
    """Enforce auth, origin, purpose-bound one-time tokens, size limits, and storage cleanup."""
    # 1. Purpose-bound native FMC open token.
    fmc_file = tmp_path / "synthetic.tar"
    fmc_file.write_bytes(b"synthetic")
    open_store = _DesktopOpenFileStore()
    fmc_tok = open_store.register_fmc(fmc_file)
    assert open_store.consume(fmc_tok) is None
    selected, identity = open_store.consume_fmc(fmc_tok)
    assert selected == fmc_file.resolve() and identity[2] == len(b"synthetic")
    assert open_store.consume_fmc(fmc_tok) is None
    assert open_store.consume_fmc(open_store.register(fmc_file)) is None
    fmc_tok = open_store.register_fmc(fmc_file)
    fmc_file.write_bytes(b"changed archive")
    assert open_store.consume_fmc(fmc_tok) is None

    # 2. Authenticated /_desktop_open and /_desktop_transfer middleware boundaries.
    dist_dir = tmp_path / "dist"
    dist_dir.mkdir()
    sample_zip = tmp_path / "sample-tsf.zip"
    sample_zip.write_bytes(b"PK\x03\x04desktop-register-stream")
    transfer_store = _DesktopTransferStore()
    ready = threading.Event()
    ready.set()
    import asyncio

    asgi = _LazyDesktopASGI(
        dist_dir,
        ready,
        {},
        open_file_store=open_store,
        transfer_store=transfer_store,
        desktop_token=AUTH_TOKEN,
        require_desktop_token=True,
    )

    def _call(method: str, path: str, *, body: bytes = b"", token: str | None = None,
              size: str | None = None, origin: str | None = "http://127.0.0.1:5050"):
        hdrs = [
            (b"host", b"127.0.0.1:5050"),
            (b"content-length", (size if size is not None else str(len(body))).encode("latin-1")),
        ]
        if origin is not None:
            hdrs.append((b"origin", origin.encode("latin-1")))
        if token is not None:
            hdrs.append((b"x-desktop-token", token.encode("latin-1")))
        scope = {
            "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
            "method": method, "scheme": "http", "path": path,
            "raw_path": path.encode("latin-1"), "query_string": b"", "root_path": "",
            "headers": hdrs, "client": ("127.0.0.1", 50000), "server": ("127.0.0.1", 5050),
        }
        sent = False
        status_code = 500
        resp_headers: dict[str, str] = {}
        out = bytearray()

        async def receive():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            return {"type": "http.disconnect"}

        async def send(msg):
            nonlocal status_code
            if msg["type"] == "http.response.start":
                status_code = int(msg["status"])
                for k, v in msg.get("headers") or ():
                    resp_headers[k.decode("latin-1").lower()] = v.decode("latin-1")
            elif msg["type"] == "http.response.body":
                out.extend(msg.get("body") or b"")

        asyncio.run(asgi(scope, receive, send))
        return status_code, resp_headers, bytes(out)

    open_req = json.dumps({"path": str(sample_zip)}).encode("utf-8")
    assert _call("POST", "/_desktop_open/register", body=open_req)[0] == 403
    assert _call("POST", "/_desktop_open/register", body=open_req, token="wrong")[0] == 403
    missing_req = json.dumps({"path": str(tmp_path / "missing.zip")}).encode("utf-8")
    assert _call("POST", "/_desktop_open/register", body=missing_req, token=AUTH_TOKEN)[0] == 404
    status_ok, _, open_body = _call("POST", "/_desktop_open/register", body=open_req, token=AUTH_TOKEN)
    assert status_ok == 200
    open_tok = json.loads(open_body)["token"]
    open_status, _, open_data = _call("GET", f"/_desktop_open/{open_tok}", token=AUTH_TOKEN)
    assert open_status == 200 and open_data == sample_zip.read_bytes()
    assert _call("GET", f"/_desktop_open/{open_tok}", token=AUTH_TOKEN)[0] == 404

    payload = b"PK\x03\x04" + (b"export" * 64_000)
    assert _call("POST", "/_desktop_transfer/register", body=payload)[0] == 403
    assert _call("POST", "/_desktop_transfer/register", body=payload, token=AUTH_TOKEN,
                 origin="https://untrusted.example")[0] == 403
    assert _call("POST", "/_desktop_transfer/register", body=b"", token=AUTH_TOKEN,
                 size=str(MAX_DESKTOP_SAVE_BYTES + 1))[0] == 413
    reg_status, reg_headers, reg_body = _call("POST", "/_desktop_transfer/register", body=payload, token=AUTH_TOKEN)
    assert reg_status == 201 and reg_headers["cache-control"] == "no-store"
    xfer_tok = json.loads(reg_body)["token"]
    get_status, get_headers, get_body = _call("GET", f"/_desktop_transfer/{xfer_tok}", token=AUTH_TOKEN)
    assert get_status == 200
    assert int(get_headers["content-length"]) == len(payload)
    assert get_body == payload
    assert _call("GET", f"/_desktop_transfer/{xfer_tok}", token=AUTH_TOKEN)[0] == 404

    # 3. Generated export streaming, session isolation, and storage budget release.
    app = create_asgi_app(config={
        "TESTING": True, "WEB_MODE": "local", "EXPORT_ARTIFACT_SPOOL_THRESHOLD_BYTES": 64,
        "TSF_SESSIONS_DIR": str(tmp_path / "tsf"),
    })
    store = _DesktopTransferStore()
    client = make_desktop_client(app, store, tmp_path)
    budget = app.state.host_app.extensions["artifact_storage_budget"]
    preview = client.post(
        "/api/preview",
        headers=AUTH_HEADERS,
        files={"file": (FG_CONVERSION_FIXTURE.name, FG_CONVERSION_FIXTURE.read_bytes(), "text/plain")},
    ).json()
    export_payload = {"source_vendor": "fortigate", "source": preview["source_evidence"]}
    assert client.post("/api/extract/excel", headers={**DIRECT, "Origin": "http://other.invalid"},
                       json=export_payload).status_code == 403
    direct_resp = client.post("/api/extract/excel", headers={**DIRECT, "Origin": "http://127.0.0.1:5000"}, json=export_payload)
    assert direct_resp.status_code == 200
    meta = direct_resp.json()
    assert budget.reserved_bytes > 0
    xfer_url = "/_desktop_transfer/" + meta["token"]
    assert client.get(xfer_url).status_code == 403
    download = client.get(xfer_url, headers=AUTH_HEADERS)
    assert int(download.headers["content-length"]) == meta["size"]
    data = download.content
    assert len(data) == meta["size"]
    with zipfile.ZipFile(io.BytesIO(data)) as workbook:
        assert workbook.testzip() is None and "xl/workbook.xml" in workbook.namelist()
    assert budget.reserved_bytes == 0
    assert client.get(xfer_url, headers=AUTH_HEADERS).status_code == 404

    conversion = client.post("/api/conversion", headers=AUTH_HEADERS, json={
        "source": {"vendor": "fortigate", "source_text": FG_CONVERSION_FIXTURE.read_text(encoding="utf-8")},
        "pair": "fortigate_to_palo_alto", "scope": "full", "options": FG_VALID_MAPPINGS,
    }).json()
    conv_url = f"/api/conversion/{conversion['conversion_id']}/export?revision=1&format=commands"
    conv_resp = client.get(conv_url, headers={**AUTH_HEADERS, "X-Desktop-Transfer": "1", "Sec-Fetch-Site": "same-origin"})
    assert conv_resp.status_code == 200
    conv_tok = conv_resp.json()["token"]
    assert client.delete("/_desktop_transfer/" + conv_tok, headers=AUTH_HEADERS).status_code == 204
    assert budget.reserved_bytes == 0

    tsf_session = str(run_upload_case(client, "tsf", tmp_path, AUTH_HEADERS)["session_id"])
    other_client = make_desktop_client(app, store, tmp_path)
    assert other_client.post("/api/tsf/health/export", headers={**DIRECT, "Origin": "http://127.0.0.1:5000"},
                             json={"session_id": tsf_session, "format": "excel"}).status_code in (403, 404)
    tsf_exp = client.post("/api/tsf/health/export", headers={**DIRECT, "Origin": "http://127.0.0.1:5000"},
                          json={"session_id": tsf_session, "format": "excel"})
    tsf_meta = tsf_exp.json()
    assert budget.reserved_bytes > 0
    tsf_data = client.get("/_desktop_transfer/" + tsf_meta["token"], headers=AUTH_HEADERS).content
    with zipfile.ZipFile(io.BytesIO(tsf_data)) as workbook:
        assert workbook.testzip() is None
    assert budget.reserved_bytes == 0
    assert client.delete(f"/api/tsf/session/{tsf_session}", headers=AUTH_HEADERS).status_code == 200


def test_failed_or_interrupted_transfer_cleanup(tmp_path: Path) -> None:
    """Failed uploads, cancelled/expired/corrupted spools, and interrupted streams release resources."""
    tsf_root = tmp_path / "tsf"
    tsf_root.mkdir()
    app = create_asgi_app(config={"TESTING": True, "WEB_MODE": "local", "TSF_SESSIONS_DIR": str(tsf_root)})
    store = _DesktopTransferStore()
    client = make_desktop_client(app, store, tmp_path)

    # Spool ownership, sealing, cancellation, truncation, and expiry.
    budget = ArtifactStorageBudget(max_artifact_bytes=100, max_total_bytes=100)
    with pytest.raises(TypeError):
        store.register_artifact(tmp_path)
    for action in ("download", "cancel", "truncate", "expire"):
        if action == "expire":
            store._ttl_seconds = 0.05
        spool = BoundedArtifactFile(budget, spool_threshold_bytes=50)
        spool.write(b"exact bytes")
        token, size = store.register_artifact(spool)
        assert size == 11
        url = "/_desktop_transfer/" + token
        if action == "download":
            assert client.get(url, headers=AUTH_HEADERS).content == b"exact bytes"
        elif action == "cancel":
            assert client.delete(url, headers=AUTH_HEADERS).status_code == 204
        elif action == "truncate":
            with pytest.raises(io.UnsupportedOperation):
                spool.write(b"replacement")
            with pytest.raises(ValueError):
                store.register_artifact(spool)
            spool._spool.truncate(3)
        else:
            deadline = time.monotonic() + 3
            while budget.reserved_bytes and time.monotonic() < deadline:
                time.sleep(0.01)
            assert budget.reserved_bytes == 0
        assert client.get(url, headers=AUTH_HEADERS).status_code == 404
        assert spool.closed and budget.reserved_bytes == 0

    # Interrupted streaming download retains reservation while open and releases on close.
    size = 1024 * 1024 + 1
    stream_budget = ArtifactStorageBudget(max_artifact_bytes=size, max_total_bytes=size)
    stream_spool = BoundedArtifactFile(stream_budget, spool_threshold_bytes=1024)
    stream_spool.write(b"x" * size)
    tok, _ = store.register_artifact(stream_spool)
    path = "/_desktop_transfer/" + tok
    with client.stream("GET", path, headers=AUTH_HEADERS) as stream_resp:
        assert stream_resp.status_code == 200
        assert client.get(path, headers=AUTH_HEADERS).status_code == 404
        first_chunk = next(stream_resp.iter_bytes())
        assert first_chunk
    assert stream_spool.closed and stream_budget.reserved_bytes == 0

    # Invalid upload fails in background and leaves no retained session directory or temp artifact.
    bad_upload = client.post(
        "/api/tsf/upload",
        headers=AUTH_HEADERS,
        files={"file": ("bad.zip", b"not-a-zip", "application/zip")},
    )
    assert bad_upload.status_code == 202
    job_id = bad_upload.json()["job_id"]
    deadline = time.monotonic() + 5.0
    status = None
    while time.monotonic() < deadline:
        prog = client.get(f"/api/tsf/progress/{job_id}", headers=AUTH_HEADERS).json()
        status = prog.get("status")
        if status == "error":
            break
        time.sleep(0.02)
    assert status == "error"
    assert not list(tsf_root.iterdir())
    assert not list(Path(store._temp_dir.name).iterdir())


@pytest.mark.slow
@pytest.mark.integration
def test_webview2_shutdown_cleanup(tmp_path: Path) -> None:
    """Exercise isolated Windows WebView2 host + Desktop backend shutdown and residue cleanup."""
    require = os.environ.get("FWMIGRATE_REQUIRE_WEBVIEW2") == "1"
    if sys.platform != "win32":
        if require:
            pytest.fail("WebView2 integration test requires Windows")
        pytest.skip("WebView2 integration test is Windows-only")

    sdk = _locate_webview2_sdk()
    if sdk is None:
        if require:
            pytest.fail("WebView2 SDK not found (set FWMIGRATE_WEBVIEW2_SDK or populate .tools/webview2)")
        pytest.skip("WebView2 SDK not available")

    try:
        import psutil  # noqa: F401
    except ImportError:
        if require:
            pytest.fail("psutil is required for WebView2 process monitoring")
        pytest.skip("psutil not installed")

    host_script = Path(__file__).with_name("webview2_host.ps1")
    profile_dir = tmp_path / "webview2_profile"
    profile_dir.mkdir()
    stop_file = tmp_path / "stop_host"
    debug_port = _find_free_port()

    backend_proc, url = start_desktop_backend(tmp_path, browser_mode=True)
    host_proc = subprocess.Popen(
        [
            "powershell.exe",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(host_script),
            "-Sdk",
            str(sdk),
            "-Profile",
            str(profile_dir),
            "-Port",
            str(debug_port),
            "-StopFile",
            str(stop_file),
            "-Url",
            url,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    backend_monitor = _ProcessMonitor(backend_proc.pid)
    host_monitor = _ProcessMonitor(host_proc.pid, profile_dir=profile_dir)
    backend_monitor.start()
    host_monitor.start()
    try:
        import requests

        # Wait briefly for WebView2 remote debugging port to become active.
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            if host_proc.poll() is not None:
                stderr = host_proc.stderr.read() if host_proc.stderr else ""
                raise AssertionError(f"WebView2 host exited early ({host_proc.returncode}): {stderr}")
            try:
                if requests.get(f"http://127.0.0.1:{debug_port}/json/version", timeout=1).status_code == 200:
                    break
            except requests.RequestException:
                time.sleep(0.2)
        else:
            raise AssertionError("WebView2 remote debugging port did not become ready")

        # Exercise sequential upload + reset against the live Desktop backend.
        for _ in range(2):
            up = requests.post(
                url + "api/tsf/upload",
                files={"file": ("synthetic-tsf.zip", make_tsf_bytes(), "application/zip")},
                timeout=15,
            )
            assert up.status_code == 202, up.text
            job_id = up.json()["job_id"]
            poll_deadline = time.monotonic() + 15.0
            while time.monotonic() < poll_deadline:
                prog = requests.get(f"{url}api/tsf/progress/{job_id}", timeout=5).json()
                if prog.get("status") == "done":
                    sid = prog["session_id"]
                    break
                time.sleep(0.05)
            else:
                raise AssertionError("TSF upload did not finish in WebView2 integration run")
            assert requests.delete(f"{url}api/tsf/session/{sid}", timeout=10).status_code == 200
    finally:
        stop_file.write_text("stop", encoding="utf-8")
        try:
            host_proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            host_proc.kill()
            host_proc.wait(timeout=5)
        if backend_proc.stdin is not None:
            backend_proc.stdin.close()
        try:
            backend_proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            backend_proc.kill()
            backend_proc.wait(timeout=5)
        host_stats = host_monitor.stop()
        backend_stats = backend_monitor.stop()

    assert host_stats["remaining_pids"] == [], f"Residual WebView2 host processes: {host_stats}"
    assert backend_stats["remaining_pids"] == [], f"Residual backend processes: {backend_stats}"
    shutil.rmtree(profile_dir)
    assert not profile_dir.exists()
