"""GitHub Releases update checker, verified downloader, and desktop update staging."""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import logging
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import uuid
import urllib.error
import urllib.request
from importlib import metadata
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse

from fwmigrate.storage.cleanup import recover_orphaned_entries, safe_delete_path

ROOT_DIR = Path(__file__).resolve().parents[3]
_PROTECTED_UPDATE_STATES = frozenset({
    "downloading",
    "started",
    "installing",
    "health_check",
    "recovery_started",
    "rollback_started",
    "rollback_failed",
})
_TERMINAL_CLEANUP_STATES = frozenset({
    "healthy",
    "rollback_verified",
    "rollback_complete",
    "cancelled",
    "failed_download",
})
_ATTEMPT_ID_RE = re.compile(r"^[0-9a-f]{32}$")
GITHUB_REPO = os.environ.get("FWMIGRATE_GITHUB_REPO", "chaziyu/firewall-migration-tool")
WORKER_BASE = "https://firewall-migration-tool-cloudflare.23120943.workers.dev"
WORKER_HOST = urlparse(WORKER_BASE).hostname
UPDATE_HEADERS = {"User-Agent": "Mozilla/5.0"}
_LOGGER = logging.getLogger(__name__)


def get_app_version() -> str:
    """Resolve current application version from pyproject.toml or installed package metadata."""
    pyproject = ROOT_DIR / "pyproject.toml"
    if pyproject.exists():
        try:
            data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            ver = str(data.get("project", {}).get("version") or "").strip()
            if ver:
                return ver
        except Exception:
            pass
    try:
        return metadata.version("firewall-migration-tool")
    except metadata.PackageNotFoundError:
        return "unknown"


APP_VERSION = get_app_version()


def parse_version_tuple(ver_str: str) -> tuple[int, ...]:
    """Parse 'v0.2.3' or '0.2.3' into a tuple of ints for comparison."""
    cleaned = ver_str.strip().lstrip("vV").split("-")[0]
    parts = []
    for segment in cleaned.split("."):
        match = re.match(r"^(\d+)", segment)
        parts.append(int(match.group(1)) if match else 0)
    return tuple(parts) or (0,)


def is_newer_version(latest: str, current: str | None = None) -> bool:
    installed = current or APP_VERSION
    return installed != "unknown" and parse_version_tuple(latest) > parse_version_tuple(installed)


def is_frozen_desktop_exe() -> bool:
    """Return True only when running inside a packaged PyInstaller Windows .exe."""
    return sys.platform == "win32" and bool(getattr(sys, "frozen", False))


def _native_update_staging_enabled() -> bool:
    return str(os.environ.get("FWMIGRATE_NATIVE_UPDATE_STAGING", "")).strip() == "1"


def _update_staging_root() -> Path:
    local_app_data = os.environ.get("LOCALAPPDATA")
    if not local_app_data:
        raise RuntimeError("Native update staging requires a per-user application data directory.")
    return Path(local_app_data) / "FirewallMigrationTool" / "updates"


def _release_staging_lock(lock_dir: Path) -> None:
    try:
        lock_dir.rmdir()
    except OSError:
        pass


def _read_transaction_state(attempt_dir: Path) -> str | None:
    tx_path = attempt_dir / "transaction.json"
    if not tx_path.is_file():
        return None
    try:
        data = json.loads(tx_path.read_text(encoding="utf-8"))
        state = data.get("state")
        return str(state).strip().lower() if isinstance(state, str) else None
    except (OSError, json.JSONDecodeError, ValueError):
        return "uncertain"


def cleanup_update_staging(
    *,
    updates_root: Path | None = None,
    legacy_root: Path | None = None,
    max_age_seconds: float = 7 * 86400,
    legacy_max_age_seconds: float = 86400,
) -> dict[str, list[str]]:
    """Transaction-aware cleanup of staged updater attempts and legacy update directory.

    Never removes recovery-critical or active attempts (e.g. rollback_failed).
    """
    removed: list[str] = []
    protected: list[str] = []
    failed: list[str] = []

    if updates_root is None:
        local_app_data = os.environ.get("LOCALAPPDATA")
        if local_app_data:
            updates_root = Path(local_app_data) / "FirewallMigrationTool" / "updates"

    if updates_root is not None and updates_root.is_dir():
        now = time.time()
        for entry in list(updates_root.iterdir()):
            if not _ATTEMPT_ID_RE.fullmatch(entry.name) or not entry.is_dir():
                continue
            state = _read_transaction_state(entry)
            if state in _PROTECTED_UPDATE_STATES or state == "uncertain":
                protected.append(entry.name)
                continue
            if state in _TERMINAL_CLEANUP_STATES:
                if safe_delete_path(entry, allowed_root=updates_root):
                    removed.append(entry.name)
                else:
                    failed.append(entry.name)
                continue
            # No transaction record: only remove if aged out.
            try:
                age = now - entry.stat().st_mtime
            except OSError:
                protected.append(entry.name)
                continue
            if age > max_age_seconds:
                if safe_delete_path(entry, allowed_root=updates_root):
                    removed.append(entry.name)
                else:
                    failed.append(entry.name)
            else:
                protected.append(entry.name)

    legacy = legacy_root if legacy_root is not None else Path(tempfile.gettempdir()) / "fw_migration_tool_update"
    if legacy.is_dir():
        report = recover_orphaned_entries(
            legacy.parent,
            matcher=lambda entry: entry.name == legacy.name and entry.is_dir(follow_symlinks=False),
            max_age_seconds=legacy_max_age_seconds,
            skip_if_locked=True,
        )
        removed.extend(report.removed)
        failed.extend(report.failed)

    if failed:
        _LOGGER.warning("Failed to remove %d updater staging entries", len(failed))
    return {"removed": removed, "protected": protected, "failed": failed}


def get_runtime_mode(is_loopback: bool) -> str:
    """Return 'cloud' | 'desktop' | 'source'."""
    if not is_loopback:
        return "cloud"
    if is_frozen_desktop_exe():
        return "desktop"
    return "source"


def check_for_updates(timeout: float = 4.0, *, is_loopback: bool = True) -> dict[str, Any]:
    """Query the cached GitHub Releases metadata through the Cloudflare Worker."""
    mode = get_runtime_mode(is_loopback)
    current_version = APP_VERSION
    if mode == "cloud":
        return {
            "mode": "cloud",
            "checked": True,
            "current_version": current_version,
            "latest_version": current_version,
            "update_available": False,
            "can_auto_install": False,
        }

    if current_version == "unknown":
        return {
            "mode": mode, "checked": False, "current_version": current_version,
            "update_available": False, "can_auto_install": False,
            "error": "Could not determine the installed version.",
        }

    api_url = f"{WORKER_BASE}/latest"
    req = urllib.request.Request(
        api_url,
        headers={
            "Accept": "application/json",
            **UPDATE_HEADERS,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {
                "mode": mode,
                "checked": True,
                "current_version": current_version,
                "latest_version": current_version,
                "update_available": False,
                "can_auto_install": False,
            }
        return {
            "mode": mode,
            "checked": False,
            "current_version": current_version,
            "update_available": False,
            "can_auto_install": False,
            "error": f"Update service returned HTTP {exc.code}",
            "error_code": "network_unavailable" if exc.code in {502, 503, 504} else "http_error",
        }
    except Exception as exc:
        reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
        transient = isinstance(reason, (socket.gaierror, TimeoutError, ConnectionError))
        _LOGGER.warning("Update metadata check failed: %s (errno=%s)",
                        type(reason).__name__, getattr(reason, "errno", None))
        return {
            "mode": mode,
            "checked": False,
            "current_version": current_version,
            "update_available": False,
            "can_auto_install": False,
            "error": "Unable to reach update server. Try again." if transient else "Update check failed. Try again.",
            "error_code": "network_unavailable" if transient else "check_failed",
        }

    tag = str(data.get("tag_name") or "").strip()
    latest_ver = tag.lstrip("vV") or current_version
    html_url = str(data.get("html_url") or f"https://github.com/{GITHUB_REPO}/releases")
    body = str(data.get("body") or "").strip()

    installer_asset = None
    portable_asset = None
    sums_asset = None
    for asset in data.get("assets") or []:
        name = str(asset.get("name") or "")
        safe_tag = bool(re.fullmatch(r"v?[A-Za-z0-9][A-Za-z0-9._+-]*", tag))
        safe_name = bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", name))
        url = f"{WORKER_BASE}/{quote(tag, safe='')}/{quote(name, safe='')}" if safe_tag and safe_name else ""
        lowered = name.lower()
        if lowered.startswith("firewallmigrationtool-setup-") and lowered.endswith(".exe"):
            installer_asset = {"name": name, "url": url, "size": int(asset.get("size") or 0)}
        elif lowered == "firewallmigrationtool.exe":
            portable_asset = {"name": name, "url": url, "size": int(asset.get("size") or 0)}
        elif name == "SHA256SUMS.txt":
            sums_asset = {"name": name, "url": url}

    selected_asset = installer_asset or portable_asset
    newer = is_newer_version(latest_ver, current_version)
    can_install = False
    install_method = None
    if newer:
        if mode == "desktop" and selected_asset and sums_asset:
            can_install = True
            install_method = "installer" if installer_asset else "portable_replace"

    return {
        "mode": mode,
        "checked": True,
        "current_version": current_version,
        "latest_version": latest_ver,
        "update_available": newer,
        "release_url": html_url,
        "release_notes": body[:1000],
        "installer_asset": installer_asset,
        "portable_asset": portable_asset,
        "sums_asset": sums_asset,
        "can_auto_install": can_install,
        "install_method": install_method,
        "native_update_staging": bool(
            mode == "desktop" and _native_update_staging_enabled() and installer_asset and sums_asset
        ),
    }


def _validate_update_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname != WORKER_HOST:
        raise ValueError(f"Refusing to download update from untrusted host: {parsed.hostname}")


def _download_bytes(url: str, timeout: float = 60.0) -> bytes:
    _validate_update_url(url)
    req = urllib.request.Request(
        url,
        headers=UPDATE_HEADERS,
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def _verify_sha256(file_bytes: bytes, filename: str, sums_text: str) -> bool:
    actual = hashlib.sha256(file_bytes).hexdigest().lower()
    return _verify_sha256_digest(actual, filename, sums_text)


def _verify_sha256_digest(actual: str, filename: str, sums_text: str) -> bool:
    sums_text = sums_text.lstrip("\ufeff")
    for line in sums_text.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and parts[1].strip("*") == filename:
            expected = parts[0].strip().lower()
            return actual.lower() == expected
    return False


def _verify_staged_installer(attempt_dir: Path, version: str, filename: str, sums_text: str) -> bool:
    record_path = attempt_dir / "handoff.json"
    installer_path = attempt_dir / filename
    if (
        record_path.is_symlink() or not record_path.is_file()
        or installer_path.is_symlink() or not installer_path.is_file()
    ):
        return False
    try:
        record = json.loads(record_path.read_text(encoding="utf-8"))
        if not isinstance(record, dict) or (
            type(record.get("schema_version")) is not int
            or record["schema_version"] != 1
            or record.get("attempt_id") != attempt_dir.name
            or record.get("target_version") != version
            or record.get("installer_basename") != filename
        ):
            return False
        expected = record.get("sha256")
        if not isinstance(expected, str) or not _verify_sha256_digest(expected, filename, sums_text):
            return False
        with installer_path.open("rb") as staged_file:
            digest = hashlib.file_digest(staged_file, "sha256").hexdigest()
    except (FileNotFoundError, UnicodeDecodeError, json.JSONDecodeError):
        return False
    if digest != expected:
        return False
    _verify_authenticode_if_required(installer_path)
    return True


def _download_asset(url: str, path: Path, timeout: float = 120.0, workers: int = 8) -> tuple[int, str, bytes]:
    _validate_update_url(url)
    if workers < 1:
        raise ValueError("Update download worker count must be positive.")
    total_size = 0
    accepts_ranges = False
    try:
        req = urllib.request.Request(url, method="HEAD", headers=UPDATE_HEADERS)
        with urllib.request.urlopen(req, timeout=15.0) as resp:
            total_size = int(resp.headers.get("Content-Length") or 0)
            accepts_ranges = resp.headers.get("Accept-Ranges", "").lower() == "bytes"
    except urllib.error.HTTPError as exc:
        if exc.code not in {405, 501}:
            raise

    downloaded_in_ranges = False
    if total_size > 0 and accepts_ranges:
        chunk_size = (total_size + workers - 1) // workers
        ranges = [
            (start, min(total_size - 1, start + chunk_size - 1))
            for start in range(0, total_size, chunk_size)
        ]
        with path.open("wb") as output:
            output.truncate(total_size)

        def fetch_range(byte_range: tuple[int, int]) -> bool:
            start, end = byte_range
            req = urllib.request.Request(
                url,
                headers={**UPDATE_HEADERS, "Range": f"bytes={start}-{end}"},
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if getattr(resp, "status", resp.getcode()) != 206:
                    return False
                if resp.headers.get("Content-Range") != f"bytes {start}-{end}/{total_size}":
                    return False
                received = 0
                with path.open("r+b") as output:
                    output.seek(start)
                    while chunk := resp.read(1024 * 1024):
                        output.write(chunk)
                        received += len(chunk)
                        if received > end - start + 1:
                            return False
                return received == end - start + 1

        with concurrent.futures.ThreadPoolExecutor(max_workers=min(workers, len(ranges))) as executor:
            downloaded_in_ranges = all(list(executor.map(fetch_range, ranges)))
        if not downloaded_in_ranges:
            path.unlink(missing_ok=True)

    if not downloaded_in_ranges:
        req = urllib.request.Request(url, headers=UPDATE_HEADERS)
        with urllib.request.urlopen(req, timeout=timeout) as resp, path.open("wb") as output:
            while chunk := resp.read(1024 * 1024):
                output.write(chunk)

    digest = hashlib.sha256()
    prefix = b""
    size = 0
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            if len(prefix) < 2:
                prefix += chunk[:2 - len(prefix)]
            digest.update(chunk)
            size += len(chunk)
    return size, digest.hexdigest(), prefix


def _verify_authenticode_if_required(exe_path: Path) -> None:
    """Optionally verify Windows Authenticode signature when FWMIGRATE_REQUIRE_SIGNED_UPDATES=1."""
    require_signed = str(os.environ.get("FWMIGRATE_REQUIRE_SIGNED_UPDATES", "")).strip().lower() in {
        "1", "true", "yes", "on",
    }
    if not require_signed:
        return
    if sys.platform != "win32":
        raise RuntimeError("Signed update verification is only supported on Windows.")
    escaped = str(exe_path).replace("'", "''")
    res = subprocess.run(
        [
            "powershell", "-NoProfile", "-Command",
            f"(Get-AuthenticodeSignature -LiteralPath '{escaped}').Status",
        ],
        capture_output=True,
        text=True,
        timeout=15,
    )
    status = (res.stdout or "").strip()
    if res.returncode != 0 or status != "Valid":
        raise RuntimeError(f"Update executable failed Authenticode signature check (status: {status or 'unknown'}).")


def download_and_trigger_install() -> dict[str, Any]:
    """Execute the packaged desktop update mechanism."""
    if not is_frozen_desktop_exe():
        raise RuntimeError("Self-update is only supported by the desktop executable.")
    info = check_for_updates(timeout=8.0, is_loopback=True)
    if not info.get("checked"):
        raise RuntimeError(info.get("error") or "Unable to reach the update service.")
    if not info.get("update_available"):
        raise RuntimeError(f"Already on the latest version (v{APP_VERSION}).")

    installer = info.get("installer_asset")
    portable = info.get("portable_asset")
    target_asset = installer or portable
    if not target_asset or not target_asset.get("url"):
        raise RuntimeError("No Windows executable asset found on the latest GitHub Release.")

    sums_asset = info.get("sums_asset")
    if not (sums_asset and sums_asset.get("url")):
        raise RuntimeError("Release is missing required SHA256SUMS.txt checksum manifest.")

    native_staging = _native_update_staging_enabled() and bool(installer)

    sums_bytes = _download_bytes(sums_asset["url"], timeout=15.0)
    sums_text = sums_bytes.decode("utf-8", errors="replace")

    exe_name = Path(target_asset["name"]).name
    if native_staging:
        version = str(info["latest_version"])
        staged_result = {
            "ok": True,
            "method": "installer",
            "staged": True,
            "latest_version": version,
            "message": f"Update v{version} is verified and ready to install.",
        }
        update_dir = _update_staging_root()
        update_dir.mkdir(parents=True, exist_ok=True)
        lock_dir = update_dir / ".staging-lock"
        try:
            lock_dir.mkdir()
        except FileExistsError:
            try:
                if time.time() - lock_dir.stat().st_mtime > 7200:
                    shutil.rmtree(lock_dir)
                    lock_dir.mkdir()
                else:
                    raise RuntimeError("An update is already being staged for this installation.")
            except OSError as exc:
                raise RuntimeError("An update is already being staged for this installation.") from exc
        try:
            now = time.time()
            for previous in update_dir.iterdir():
                if (
                    not re.fullmatch(r"[0-9a-f]{32}", previous.name)
                    or previous.is_symlink()
                    or previous.is_junction()
                    or not previous.is_dir()
                ):
                    continue
                try:
                    state = _read_transaction_state(previous)
                    if state in _PROTECTED_UPDATE_STATES or state == "uncertain":
                        continue
                    if state in _TERMINAL_CLEANUP_STATES or (state is None and now - previous.stat().st_mtime > 7 * 86400):
                        if not safe_delete_path(previous, allowed_root=update_dir):
                            _LOGGER.warning("Could not remove obsolete update attempt: %s", previous.name)
                    elif _verify_staged_installer(previous, version, exe_name, sums_text):
                        _release_staging_lock(lock_dir)
                        return {**staged_result, "attempt_id": previous.name}
                except OSError:
                    raise RuntimeError("A previous update attempt could not be recovered safely.")
        except Exception:
            _release_staging_lock(lock_dir)
            raise
        attempt_id = uuid.uuid4().hex
        attempt_dir = update_dir / attempt_id
        try:
            attempt_dir.mkdir()
        except Exception:
            _release_staging_lock(lock_dir)
            raise
        exe_path = attempt_dir / exe_name
    else:
        update_dir = Path(tempfile.gettempdir()) / "fw_migration_tool_update"
        update_dir.mkdir(parents=True, exist_ok=True)
        exe_path = update_dir / exe_name
        attempt_id = ""
    download_path = exe_path.with_suffix(exe_path.suffix + ".part")
    try:
        size, digest, prefix = _download_asset(target_asset["url"], download_path)
        if size < 1024 or prefix != b"MZ":
            raise RuntimeError("Downloaded executable is invalid or corrupted.")
        if not _verify_sha256_digest(digest, exe_name, sums_text):
            raise RuntimeError("SHA-256 checksum verification failed for downloaded update.")
        download_path.replace(exe_path)
    except Exception:
        if not safe_delete_path(download_path, allowed_root=update_dir):
            _LOGGER.warning("Failed to remove partial update download: %s", download_path.name)
        if native_staging:
            if not safe_delete_path(attempt_dir, allowed_root=update_dir):
                _LOGGER.warning("Failed to remove failed update attempt dir: %s", attempt_dir.name)
            _release_staging_lock(lock_dir)
        raise
    try:
        _verify_authenticode_if_required(exe_path)
    except Exception:
        if not safe_delete_path(exe_path, allowed_root=update_dir):
            _LOGGER.warning("Failed to remove unverified update executable: %s", exe_path.name)
        if native_staging:
            if not safe_delete_path(attempt_dir, allowed_root=update_dir):
                _LOGGER.warning("Failed to remove rejected update attempt dir: %s", attempt_dir.name)
            _release_staging_lock(lock_dir)
        raise
    if native_staging:
        try:
            record = {
                "schema_version": 1,
                "attempt_id": attempt_id,
                "target_version": version,
                "installer_basename": exe_name,
                "sha256": digest,
            }
            (attempt_dir / "handoff.json").write_text(json.dumps(record, separators=(",", ":")), encoding="utf-8")
            return {**staged_result, "attempt_id": attempt_id}
        except Exception:
            if not safe_delete_path(attempt_dir, allowed_root=update_dir):
                _LOGGER.warning("Failed to remove incomplete update attempt dir: %s", attempt_dir.name)
            raise
        finally:
            _release_staging_lock(lock_dir)
    current_exe = sys.executable
    batch_path = update_dir / "run_update.cmd"
    if installer:
        launcher = Path(current_exe).parent.parent / "FirewallMigrationTool.exe"
        restart_exe = launcher if launcher.is_file() else current_exe
        install_log = update_dir / "setup.log"
        batch_contents = (
            "@echo off\r\n"
            "ping 127.0.0.1 -n 3 > nul\r\n"
            f'"{exe_path}" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /CLOSEAPPLICATIONS /LOG="{install_log}"\r\n'
            "if errorlevel 1 exit /b 1\r\n"
            f'start "" "{restart_exe}"\r\n'
        )
    else:
        batch_contents = (
            "@echo off\r\n"
            "ping 127.0.0.1 -n 3 > nul\r\n"
            f'move /Y "{exe_path}" "{current_exe}"\r\n'
            f'start "" "{current_exe}"\r\n'
        )
    batch_path.write_text(batch_contents, encoding="utf-8", newline="")

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(
        subprocess, "CREATE_BREAKAWAY_FROM_JOB", 0
    )
    subprocess.Popen(
        ["cmd.exe", "/c", str(batch_path)],
        creationflags=creationflags,
        close_fds=True,
    )

    threading.Timer(0.6, lambda: os._exit(0)).start()

    return {
        "ok": True,
        "method": "installer" if installer else "portable_replace",
        "latest_version": info["latest_version"],
        "installer_path": str(exe_path),
        "message": f"Update v{info['latest_version']} verified and launched. Restarting automatically…",
    }
