"""Run the Windows native signed-manifest verifier against disposable keys.

The private keys are generated and used in memory. Only public modulus headers,
synthetic manifests, signatures, and installer bytes are written to a temporary
directory. Run from an x64 Visual Studio developer prompt with cryptography installed.
"""

from __future__ import annotations

import base64
import atexit
import argparse
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from scripts.desktop_version import write_header
VERIFY_SOURCE = ROOT / "tests/tooling/verify_release_manifest.cpp"
SIGNATURE_HEADER = ROOT / "scripts/native_launcher/update_manifest_signature.h"
WEBVIEW2_INCLUDE = ROOT / ".tools/webview2/build/native/include"
WEBVIEW2_LOADER = ROOT / ".tools/webview2/build/native/x64/WebView2LoaderStatic.lib"
_ACTIVE_EVIDENCE: dict[str, object] | None = None
_ACTIVE_EVIDENCE_PATH: Path | None = None


def acceptance_stage_dir() -> Path:
    configured = os.environ.get("FWMIGRATE_ACCEPTANCE_STAGE_DIR")
    stage = Path(configured) if configured else ROOT / "installer/acceptance-build/dist/FirewallMigrationTool"
    if not stage.is_dir() or not (stage / "frontend_dist/index.html").is_file() or not (stage / "backend").is_dir():
        raise SystemExit("Packaged acceptance stage is incomplete; set FWMIGRATE_ACCEPTANCE_STAGE_DIR to the clean desktop build stage.")
    return stage


def save_acceptance_evidence() -> None:
    if _ACTIVE_EVIDENCE is None or _ACTIVE_EVIDENCE_PATH is None:
        return
    _ACTIVE_EVIDENCE_PATH.parent.mkdir(parents=True, exist_ok=True)
    temporary = _ACTIVE_EVIDENCE_PATH.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(_ACTIVE_EVIDENCE, indent=2) + "\n", encoding="utf-8")
    temporary.replace(_ACTIVE_EVIDENCE_PATH)


def acceptance_phase(name: str) -> None:
    if _ACTIVE_EVIDENCE is not None:
        _ACTIVE_EVIDENCE["phase"] = name
        save_acceptance_evidence()


def acceptance_passed(outcome: str) -> None:
    if _ACTIVE_EVIDENCE is not None:
        outcomes = _ACTIVE_EVIDENCE.setdefault("outcomes", [])
        assert isinstance(outcomes, list)
        outcomes.append(outcome)
        save_acceptance_evidence()


def public_header(key: rsa.RSAPrivateKey) -> str:
    modulus = key.public_key().public_numbers().n.to_bytes(384, "big").hex()
    return (
        "#pragma once\n"
        "// Ephemeral test-only RSA-3072 public key.\n"
        "static constexpr char kUpdateManifestPublicModulusHex[] =\n"
        f'    "{modulus}";\n'
    )


def sign(key: rsa.RSAPrivateKey, manifest: bytes) -> bytes:
    return base64.b64encode(key.sign(manifest, padding.PKCS1v15(), hashes.SHA256()))


def require_interactive_windows_session() -> None:
    import ctypes
    from ctypes import wintypes

    session_id = wintypes.DWORD()
    if not ctypes.windll.kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(session_id)):
        raise RuntimeError("Could not identify the Windows runner session.")
    if session_id.value == 0:
        raise RuntimeError("Packaged acceptance requires an interactive Windows session, not session 0.")
    user32 = ctypes.windll.user32
    user32.OpenInputDesktop.restype = wintypes.HANDLE
    user32.OpenInputDesktop.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    desktop = user32.OpenInputDesktop(0, False, 0x0001)  # DESKTOP_READOBJECTS
    if not desktop:
        raise RuntimeError("Packaged acceptance could not open the runner input desktop.")
    user32.CloseDesktop(desktop)


def compile_verifier(root: Path, compiler: str, output: Path) -> None:
    result = subprocess.run(
        [compiler, "/nologo", "/EHsc", "/std:c++17", str(root / "tests/tooling/verify_release_manifest.cpp"), "/link", "bcrypt.lib", "crypt32.lib", f"/OUT:{output}"],
        cwd=root,
        capture_output=True,
        text=True,
    )
    if result.returncode:
        raise RuntimeError(f"MSVC verifier build failed ({result.returncode}):\n{result.stdout}\n{result.stderr}")


def compile_acceptance_binaries(root: Path, compiler: str, key: rsa.RSAPrivateKey,
                                version: str, run_id: str, health_timeout_ms: int = 60_000) -> None:
    if not WEBVIEW2_INCLUDE.is_dir() or not WEBVIEW2_LOADER.is_file():
        raise SystemExit("Repository WebView2 SDK is unavailable; run the desktop dependency bootstrap first.")
    native = root / "scripts/native_launcher"
    assets = root / "scripts/assets"
    native.mkdir(parents=True, exist_ok=True)
    assets.mkdir(parents=True, exist_ok=True)
    src_native = ROOT / "scripts/native_launcher"
    for src_path in src_native.rglob("*"):
        if not src_path.is_file() or src_path.name == "update_manifest_public_key.h":
            continue
        rel = src_path.relative_to(src_native)
        dst_path = native / rel
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        if src_path.suffix in {".cpp", ".h", ".rc"}:
            source = src_path.read_text(encoding="utf-8")
            suffix = "NativeTest" + run_id
            for old in ("FirewallMigrationToolAcceptance", "Firewall Migration Tool Acceptance"):
                source = source.replace(old, suffix)
            source = source.replace("FirewallMigrationTool_Acceptance", suffix + "_")
            source = source.replace("2D73103D-8AB9-4D7A-95E4-2FE3C069A8F1", run_id)
            source = source.replace("FirewallMigrationTool.Acceptance", suffix)
            if rel.as_posix() == "webview/webview_host.cpp":
                marker = "bridgeScript.replace(generationPosition, generationToken.size(), std::to_wstring(app.backend_generation));"
                test_script = '''
#ifdef FWMIGRATE_TEST_UPDATE_AUTORUN
                        if (GetEnvironmentVariableW(L"FWMIGRATE_TEST_AUTO_UPDATE", nullptr, 0)) {
                        bridgeScript += LR"JS(window.addEventListener('pywebviewready', function() {
  setTimeout(function() {
    window.pywebview.api.update_check()
      .then(function() { return window.pywebview.api.update_download(); })
      .then(function(result) { return window.pywebview.api.install_update(result.attempt_id); })
      .catch(function() { window.pywebview.api.startup_mark('test_update_failed'); });
  }, 500);
});)JS";
                        }
#endif
'''
                if marker not in source:
                    raise RuntimeError("Could not locate bridge script insertion point in test launcher source.")
                source = source.replace(marker, marker + test_script)
            if rel.as_posix() == "update_helper.cpp":
                source = source.replace(
                    "WaitForMultipleObjects(2, waits, FALSE, 60000)",
                    f"WaitForMultipleObjects(2, waits, FALSE, {health_timeout_ms})",
                )
                marker = '''    if (!WriteTransactionState(L"installing")) {
        ShowFailure(L"Could not record update status. Update setup was not started."); return;
    }
'''
                interrupt = '''#ifdef FWMIGRATE_TEST_UPDATE_INTERRUPT
    if (GetEnvironmentVariableW(L"FWMIGRATE_TEST_PAUSE_BEFORE_SETUP", nullptr, 0)) Sleep(30000);
#endif
'''
                if marker not in source:
                    raise RuntimeError("Could not find update install boundary for test interruption hook.")
                source = source.replace(marker, marker + interrupt)
            dst_path.write_text(source, encoding="utf-8")
        else:
            shutil.copy2(src_path, dst_path)
    for source_name in ("app.ico", "FirewallMigrationTool.manifest"):
        shutil.copy2(ROOT / "scripts/assets" / source_name, assets / source_name)
    (native / "update_manifest_public_key.h").write_text(public_header(key), encoding="ascii")

    write_header(native, version)
    resource = root / "resource.res"
    result = subprocess.run(
        ["rc.exe", "/nologo", "/fo", str(resource), str(native / "resource.rc")],
        cwd=root, capture_output=True, text=True,
    )
    if result.returncode:
        raise RuntimeError(f"Test launcher resource build failed ({result.returncode}):\n{result.stdout}\n{result.stderr}")
    launcher_sources = [
        str(native / rel) for rel in (
            "main.cpp",
            "utilities/encoding.cpp",
            "utilities/json.cpp",
            "utilities/paths.cpp",
            "utilities/preferences.cpp",
            "diagnostics/trace.cpp",
            "tasks/task_manager.cpp",
            "http/winhttp_client.cpp",
            "backend_process/backend_process.cpp",
            "file_transfer/file_transfer.cpp",
            "updater/verification.cpp",
            "updater/release_client.cpp",
            "updater/download.cpp",
            "updater/coordinator.cpp",
            "webview/webview_host.cpp",
            "bridge/js_bridge.cpp",
            "window/window_state.cpp",
            "window/window_manager.cpp",
        )
    ]
    launcher_args = [
        compiler, "/nologo", "/O2", "/MT", "/EHsc", "/utf-8", "/std:c++17",
        "/DUNICODE", "/D_UNICODE", "/DNDEBUG",
        "/DFWMIGRATE_ACCEPTANCE_BUILD", "/DFWMIGRATE_TEST_UPDATE_FIXTURE", "/DFWMIGRATE_TEST_UPDATE_AUTORUN",
        "/I", str(native), "/I", str(WEBVIEW2_INCLUDE), "/Fe" + str(root / "FirewallMigrationTool.exe"),
        *launcher_sources, str(resource), "/link", "/SUBSYSTEM:WINDOWS",
        str(WEBVIEW2_LOADER), "user32.lib", "gdi32.lib", "shell32.lib", "ole32.lib",
        "oleaut32.lib", "shlwapi.lib", "advapi32.lib", "crypt32.lib", "bcrypt.lib",
        "winhttp.lib", "wintrust.lib", "version.lib",
    ]
    result = subprocess.run(launcher_args, cwd=root, capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(f"Test launcher build failed ({result.returncode}):\n{result.stdout}\n{result.stderr}")
    updater_sources = [
        str(native / rel) for rel in (
            "update_helper.cpp",
            "updater/transaction.cpp",
            "updater/rollback.cpp",
            "updater/updater_window.cpp",
        )
    ]
    helper_args = [
        compiler, "/nologo", "/O2", "/MT", "/EHsc", "/utf-8", "/std:c++17",
        "/DUNICODE", "/D_UNICODE", "/DNDEBUG", "/DFWMIGRATE_ACCEPTANCE_BUILD", "/DFWMIGRATE_TEST_UPDATE_INTERRUPT",
        "/I", str(native), "/Fe" + str(root / "FirewallMigrationToolUpdater.exe"), *updater_sources, str(resource),
        "/link", "/SUBSYSTEM:WINDOWS", "user32.lib", "gdi32.lib", "shell32.lib", "advapi32.lib",
        "bcrypt.lib", "comctl32.lib", "crypt32.lib", "wintrust.lib", "version.lib", "uxtheme.lib",
    ]
    result = subprocess.run(helper_args, cwd=root, capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(f"Test updater build failed ({result.returncode}):\n{result.stdout}\n{result.stderr}")


def verify_native_desktop_contracts(root: Path, compiler: str, run_id: str) -> None:
    # compile_acceptance_binaries has already made a uniquely named native copy.
    native = root / "scripts/native_launcher"
    executable = root / "verify_native_desktop_contracts.exe"
    sources = [native / name for name in (
        "utilities/encoding.cpp", "utilities/json.cpp", "utilities/paths.cpp",
        "utilities/preferences.cpp", "window/window_state.cpp", "tasks/task_manager.cpp",
        "http/winhttp_client.cpp",
    )]
    result = subprocess.run([
        compiler, "/nologo", "/O2", "/Gy", "/MT", "/EHsc", "/utf-8", "/std:c++17",
        "/DUNICODE", "/D_UNICODE", "/DNDEBUG", "/DFWMIGRATE_ACCEPTANCE_BUILD",
        "/I", str(native), "/I", str(WEBVIEW2_INCLUDE), "/Fe" + str(executable),
        str(VERIFY_SOURCE.with_name("verify_native_desktop_contracts.cpp")),
        *(str(path) for path in sources), "/link", "/OPT:REF", "user32.lib", "gdi32.lib",
        "shell32.lib", "ole32.lib", "oleaut32.lib", "shlwapi.lib", "advapi32.lib",
        "crypt32.lib", "bcrypt.lib", "winhttp.lib", "version.lib",
    ], cwd=root, capture_output=True, text=True, timeout=180)
    if result.returncode:
        raise RuntimeError(f"Native desktop contract build failed:\n{result.stdout}\n{result.stderr}")
    class TransferFixture(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.headers.get("X-Desktop-Token") != "synthetic-desktop-token":
                self.send_error(403)
                return
            if self.path not in ("/_desktop_transfer/" + "A" * 43, "/_desktop_transfer/" + "B" * 43):
                self.send_error(404)
                return
            body = b"synthetic-export"
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            # The B response deliberately ends before its declared length.
            self.send_header("Content-Length", str(len(body) + (10 if self.path.endswith("B" * 43) else 0)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, _format: str, *args: object) -> None:
            pass

    with HTTPServer(("127.0.0.1", 0), TransferFixture) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            result = subprocess.run([str(executable), "NativeTest" + run_id, str(server.server_port)], cwd=root,
                                    capture_output=True, text=True, timeout=60)
        finally:
            server.shutdown()
            worker.join()
    if result.returncode:
        raise RuntimeError(f"Native desktop contract test failed ({result.returncode}):\n"
                           f"{result.stdout}\n{result.stderr}")
    print(result.stdout.strip())


def build_installer(root: Path, version: str, run_id: str, output: Path,
                    broken_frontend: bool = False) -> Path:
    base = acceptance_stage_dir()
    stage = root / f"stage-{version}"
    shutil.copytree(base, stage)
    if broken_frontend:
        (stage / "frontend_dist/index.html").write_text(
            "<!doctype html><html><head><title>health failure fixture</title></head><body>no app</body></html>",
            encoding="utf-8",
        )
    shutil.copy2(root / "FirewallMigrationTool.exe", stage / "FirewallMigrationTool.exe")
    shutil.copy2(root / "FirewallMigrationToolUpdater.exe", stage / "FirewallMigrationToolUpdater.exe")
    script = (ROOT / "scripts/installer/FirewallMigrationTool.iss").read_text(encoding="utf-8")
    script = script.replace("2D73103D-8AB9-4D7A-95E4-2FE3C069A8F1", run_id)
    script = script.replace("FirewallMigrationToolAcceptanceMainWindow", "NativeTest" + run_id + "MainWindow")
    script = script.replace(
        "Firewall Migration Tool Acceptance",
        f"Firewall Migration Tool Native Acceptance {run_id[:8]}",
    )
    script = script.replace(
        r'{localappdata}\Programs\Firewall Migration Tool Acceptance',
        rf'{{localappdata}}\Programs\Firewall Migration Tool Native Acceptance {run_id[:8]}',
    )
    isolated_iss = root / f"FirewallMigrationTool-{version}.iss"
    script = script.replace(
        r"SetupIconFile=..\..\scripts\assets\app.ico",
        "SetupIconFile=" + str((ROOT / "scripts/assets/app.ico").resolve()),
    )
    isolated_iss.write_text(script, encoding="utf-8")
    iscc = next((path for path in (
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Inno Setup 6/ISCC.exe",
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Inno Setup 6/ISCC.exe",
        Path(os.environ.get("LOCALAPPDATA", "")) / "Programs/Inno Setup 6/ISCC.exe",
    ) if path.is_file()), None)
    if not iscc:
        raise SystemExit("Inno Setup 6 compiler was not found.")
    output.mkdir(parents=True, exist_ok=True)
    result = subprocess.run([
        str(iscc), f"/DAppVersion={version}", "/DAcceptanceBuild=1",
        f"/DStageDir={stage}", f"/DOutputDirPath={output}", str(isolated_iss),
    ], capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(f"Disposable installer build {version} failed ({result.returncode}):\n{result.stdout}\n{result.stderr}")
    installer = output / f"FirewallMigrationTool-Acceptance-Setup-{version}.exe"
    if not installer.is_file():
        raise RuntimeError(f"Inno Setup did not produce {installer.name}.")
    return installer


def install_disposable(installer: Path, install_dir: Path, timeout: int = 120,
                       log_path: Path | None = None) -> None:
    command = [
        str(installer), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART",
        "/CURRENTUSER", f"/DIR={install_dir}",
    ]
    if log_path is not None:
        command.append(f"/LOG={log_path}")
    result = subprocess.run(command, timeout=timeout, capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(f"Disposable installer failed ({result.returncode}): {result.stdout}\n{result.stderr}")



def verify_manual_installer_shutdown(installer: Path, install_dir: Path, state_suffix: str, log: Path) -> None:
    """Exercise actual Setup over visible, tray-hidden and unresponsive launchers."""
    import ctypes
    from ctypes import wintypes
    import psutil

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
    user32.FindWindowW.restype = wintypes.HWND
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.IsWindowVisible.argtypes = [wintypes.HWND]
    user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    env = os.environ.copy()
    env.pop("FWMIGRATE_TEST_AUTO_UPDATE", None)
    for mode in ("visible", "tray", "unresponsive"):
        log.unlink(missing_ok=True)
        process = subprocess.Popen([str(install_dir / "FirewallMigrationTool.exe")], cwd=install_dir, env=env)
        try:
            wait_for_log_event(log, "frontend_shell_interactive", timeout=60)
            hwnd = user32.FindWindowW(state_suffix + "MainWindow", None)
            pid = wintypes.DWORD()
            if not hwnd or not user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid)) or pid.value != process.pid:
                raise RuntimeError("Could not identify the isolated running launcher.")
            if mode == "tray":
                if not user32.PostMessageW(hwnd, 0x0010, 0, 0):
                    raise ctypes.WinError(ctypes.get_last_error())
                deadline = time.monotonic() + 10
                while user32.IsWindowVisible(hwnd) and time.monotonic() < deadline:
                    time.sleep(0.1)
                if user32.IsWindowVisible(hwnd) or process.poll() is not None:
                    raise RuntimeError("Normal close did not preserve close-to-tray behavior.")
            if mode == "unresponsive":
                psutil.Process(process.pid).suspend()
            setup_log = log.parent / f"manual-setup-{mode}.log"
            setup_log.unlink(missing_ok=True)
            install_disposable(installer, install_dir, log_path=setup_log)
            process.wait(timeout=10)
            assert_no_disposable_processes(install_dir, state_suffix)
            if mode == "unresponsive":
                content = setup_log.read_bytes()
                # Inno Setup logs can be UTF-8 or UTF-16.
                text = content.decode("utf-16" if content.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8", errors="replace")
                if "graceful timeout; terminating verified process" not in text:
                    raise RuntimeError("Setup did not record the verified termination fallback.")
            else:
                wait_for_log_event(log, "installer_shutdown_requested", timeout=5)
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=10)


def write_fixture(root: Path, version: str, installer: Path, key: rsa.RSAPrivateKey,
                  mode: str = "valid") -> None:
    fixture = root / "fixtures"
    tag = f"v{version}"
    release = fixture / tag
    release.mkdir(parents=True, exist_ok=True)
    name = installer.name
    payload = installer.read_bytes()
    manifest = f"{hashlib.sha256(payload).hexdigest()}  {name}\n".encode("ascii")
    signed_manifest = manifest
    signing_key = key
    if mode == "unrelated-key":
        signing_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    if mode == "tampered-manifest":
        manifest += b"# modified after signing\n"
    if mode == "invalid-signature":
        signature = sign(signing_key, signed_manifest)[:-1] + b"!"
    else:
        signature = sign(signing_key, signed_manifest)
    if mode == "tampered-installer":
        payload = bytes([payload[0] ^ 1]) + payload[1:]
    (release / name).write_bytes(payload)
    (release / "SHA256SUMS.txt").write_bytes(manifest)
    (release / "SHA256SUMS.txt.sig").write_bytes(signature)
    assets = [
        {"name": name, "size": len(installer.read_bytes())},
        {"name": "SHA256SUMS.txt", "size": len(manifest)},
        {"name": "SHA256SUMS.txt.sig", "size": len(signature)},
    ]
    metadata = {"tag_name": tag, "assets": assets, "html_url": "", "body": "test"}
    (fixture / "latest.json").write_text(json.dumps(metadata), encoding="utf-8")


def existing_install_locations() -> set[Path]:
    import winreg

    paths: set[Path] = set()
    uninstall = r"Software\Microsoft\Windows\CurrentVersion\Uninstall"
    for app_id in (
        "{8F6A2E54-9C1D-4E7A-B3C2-5A4D7E9F1B02}_is1",
        "{2D73103D-8AB9-4D7A-95E4-2FE3C069A8F1}_is1",
    ):
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, uninstall + "\\" + app_id) as key:
                value, _ = winreg.QueryValueEx(key, "InstallLocation")
                if value:
                    paths.add(Path(value).resolve())
        except OSError:
            pass
    return paths


def assert_isolated_target(install_dir: Path, run_id: str) -> None:
    existing = existing_install_locations()
    resolved = install_dir.resolve()
    if resolved in existing or any(path in resolved.parents or resolved in path.parents for path in existing):
        raise RuntimeError("Disposable install target overlaps a registered production/acceptance install.")
    if run_id in {"8F6A2E54-9C1D-4E7A-B3C2-5A4D7E9F1B02", "2D73103D-8AB9-4D7A-95E4-2FE3C069A8F1"}:
        raise RuntimeError("Disposable installer ID collides with an installed application.")


def registered_version(run_id: str) -> str | None:
    import winreg

    key_path = rf"Software\Microsoft\Windows\CurrentVersion\Uninstall\{{{run_id}}}_is1"
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path) as key:
            value, _ = winreg.QueryValueEx(key, "DisplayVersion")
            return str(value)
    except OSError:
        return None


def registered_uninstaller(run_id: str, install_dir: Path) -> Path:
    import winreg

    key_path = rf"Software\Microsoft\Windows\CurrentVersion\Uninstall\{{{run_id}}}_is1"
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path) as key:
        command, _ = winreg.QueryValueEx(key, "UninstallString")
    parts = shlex.split(str(command), posix=False)
    if not parts:
        raise RuntimeError("Disposable uninstall command is empty.")
    executable = Path(parts[0].strip('"'))
    if executable.parent.resolve() != install_dir.resolve() or not executable.name.lower().startswith("unins"):
        raise RuntimeError("Disposable uninstall command points outside the isolated install directory.")
    if not executable.is_file():
        candidates = sorted(install_dir.glob("unins*.exe"))
        executable = candidates[-1] if candidates else executable
    return executable


def capture_update_evidence(updates: Path, log: Path) -> None:
    if _ACTIVE_EVIDENCE is not None and updates.is_dir():
        observed: list[dict[str, object]] = []
        for attempt in updates.iterdir():
            state_path = attempt / "transaction.json"
            if not state_path.is_file():
                continue
            try:
                transaction = json.loads(state_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            observed.append({
                "state": transaction.get("state"),
                "target_version": transaction.get("target_version"),
                "failure_stage": transaction.get("failure_stage"),
                "setup_exit_code": transaction.get("setup_exit_code"),
            })
        _ACTIVE_EVIDENCE["observed_transactions"] = observed
        if log.is_file():
            safe_events: list[dict[str, object]] = []
            for line in log.read_text(encoding="utf-8", errors="replace").splitlines()[-100:]:
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                safe: dict[str, object] = {}
                for field in ("event", "process", "state", "stage"):
                    value = event.get(field)
                    if isinstance(value, str) and len(value) <= 64 and re.fullmatch(r"[a-z_]+", value):
                        safe[field] = value
                for field in ("code", "elapsed_ms"):
                    value = event.get(field)
                    if isinstance(value, int) and 0 <= value <= 2**31 - 1:
                        safe[field] = value
                if safe:
                    safe_events.append(safe)
            _ACTIVE_EVIDENCE["observed_events"] = safe_events
        save_acceptance_evidence()

def wait_for_update(app_data_name: str, expected_state: str,
                    timeout: float = 150, *, expected_attempt: Path | None = None) -> Path | None:
    updates = Path(os.environ["LOCALAPPDATA"]) / app_data_name / "updates"
    log = Path(os.environ["LOCALAPPDATA"]) / app_data_name / "logs/desktop-events.jsonl"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if updates.is_dir():
            attempts = (expected_attempt,) if expected_attempt is not None else updates.iterdir()
            for attempt in attempts:
                state_path = attempt / "transaction.json"
                if not state_path.is_file():
                    continue
                try:
                    transaction = json.loads(state_path.read_text(encoding="utf-8"))
                    state = transaction.get("state")
                except (OSError, json.JSONDecodeError):
                    continue
                if state == expected_state or (expected_state == "rollback-terminal" and state in {"rolled_back", "rollback_failed"}):
                    return attempt
                if state in {"failed", "rolled_back", "rollback_failed", "healthy"}:
                    capture_update_evidence(updates, log)
                    raise RuntimeError(
                        f"Disposable update reached unexpected terminal state {state!r} "
                        f"at {transaction.get('failure_stage')!r} "
                        f"(setup exit code {transaction.get('setup_exit_code')!r}); "
                        f"expected {expected_state!r}."
                    )
        if expected_state == "rejected" and log.is_file():
            try:
                events = log.read_text(encoding="utf-8", errors="replace")
                if any(code in events for code in ("update_signature_rejected", "update_checksum_rejected")):
                    return None
            except OSError:
                pass
        time.sleep(0.2)
    capture_update_evidence(updates, log)
    raise TimeoutError(f"Disposable update did not reach {expected_state!r} in {timeout}s.")


def wait_for_log_event(log: Path, event: str, timeout: float = 30) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if log.is_file() and event in log.read_text(encoding="utf-8", errors="replace"):
            return
        time.sleep(0.2)
    raise TimeoutError(f"Desktop did not record {event!r} within {timeout}s.")


def terminate_attempt_helper(attempt: Path) -> None:
    import psutil

    helper = (attempt / "FirewallMigrationToolUpdater.exe").resolve()
    matches = []
    for process in psutil.process_iter(("exe",)):
        try:
            if process.info["exe"] and Path(process.info["exe"]).resolve() == helper:
                matches.append(process)
        except (psutil.Error, OSError):
            continue
    if len(matches) != 1:
        raise RuntimeError(f"Expected one disposable updater at the interruption point; found {len(matches)}.")
    matches[0].terminate()
    matches[0].wait(timeout=10)


def close_attempt_helper(attempt: Path, timeout: float = 15) -> None:
    import ctypes
    from ctypes import wintypes
    import psutil

    helper = (attempt / "FirewallMigrationToolUpdater.exe").resolve()
    targets = []
    for process in psutil.process_iter(("exe",)):
        try:
            if process.info["exe"] and Path(process.info["exe"]).resolve() == helper:
                targets.append(process)
        except (psutil.Error, OSError):
            continue
    if not targets:
        return
    user32 = ctypes.windll.user32
    callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    for process in targets:
        pid = process.pid
        windows: list[int] = []

        @callback_type
        def visit(hwnd: int, _unused: int) -> bool:
            owner = wintypes.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
            if owner.value == pid:
                windows.append(hwnd)
                return False
            return True

        user32.EnumWindows(visit, 0)
        if windows:
            user32.SendMessageTimeoutW(windows[0], 0x0010, 0, 0, 0x0002, 2000, None)
        process.wait(timeout=timeout)


def disposable_process_counts(install_dir: Path) -> tuple[int, int]:
    import psutil

    launcher_count = backend_count = 0
    for process in psutil.process_iter(("exe",)):
        try:
            executable = process.info["exe"]
            if not executable:
                continue
            path = Path(executable).resolve()
            if install_dir.resolve() not in path.parents:
                continue
            if path.name.lower() == "firewallmigrationtool.exe":
                launcher_count += 1
            elif path.name.lower() == "fwmigrate-server.exe":
                backend_count += 1
        except (psutil.Error, OSError):
            continue
    return launcher_count, backend_count


def assert_no_disposable_processes(install_dir: Path, state_suffix: str) -> None:
    import psutil

    install = install_dir.resolve()
    updates = (Path(os.environ["LOCALAPPDATA"]) / state_suffix / "updates").resolve()
    for process in psutil.process_iter(("exe",)):
        try:
            executable = process.info["exe"]
            if not executable:
                continue
            path = Path(executable).resolve()
            if install in path.parents or updates in path.parents:
                raise RuntimeError("Disposable acceptance left an application or updater process running.")
        except (psutil.Error, OSError):
            continue


def file_sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def run_webview_shutdown_acceptance(root: Path, compiler: str,
                                   key: rsa.RSAPrivateKey) -> dict[str, object]:
    import psutil

    run_id = str(uuid.uuid4()).upper()
    state_suffix = "NativeTest" + run_id
    build = root / "webview-smoke"
    compile_acceptance_binaries(build, compiler, key, "0.0.18", run_id)
    stage = build / "stage"
    shutil.copytree(acceptance_stage_dir(), stage)
    shutil.copy2(build / "FirewallMigrationTool.exe", stage / "FirewallMigrationTool.exe")
    shutil.copy2(build / "FirewallMigrationToolUpdater.exe", stage / "FirewallMigrationToolUpdater.exe")
    fixture = build / "fixtures"
    fixture.mkdir()
    (fixture / "latest.json").write_text(
        json.dumps({"tag_name": "v0.0.18", "assets": [], "html_url": "", "body": ""}),
        encoding="utf-8",
    )
    report_dir = build / "benchmark"
    benchmark_script = ROOT / "scripts/benchmarks/benchmark_desktop_startup.py"
    benchmark = subprocess.run([
        sys.executable, str(benchmark_script),
        "--exe", str(stage / "FirewallMigrationTool.exe"), "--output", str(report_dir),
        "--runs", "2", "--warmup", "0",
        "--first-observation-count", "2", "--startup-timeout", "45", "--close-timeout", "15",
        "--sample-interval", "0.05",
    ], cwd=ROOT, env={**os.environ, "FWMIGRATE_TEST_UPDATE_FIXTURE_DIR": str(fixture)},
       capture_output=True, text=True, timeout=180)
    if benchmark.returncode:
        raise RuntimeError(f"WebView shutdown benchmark failed ({benchmark.returncode}):\n{benchmark.stdout}\n{benchmark.stderr}")
    trace_events: list[dict[str, object]] = []
    for trace in (report_dir / "traces").glob("*/*.jsonl"):
        for line in trace.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                trace_events.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    exited = [event for event in trace_events if event.get("event") == "webview_exit_handler_removed"]
    cleaned = [event for event in trace_events if event.get("event") == "webview_profile_cleanup_complete"]
    timed_out = [event for event in trace_events if event.get("event") == "webview_profile_cleanup_timed_out"]
    security = [event for event in trace_events if event.get("event") == "webview_security_settings_verified"]
    security_failed = [event for event in trace_events if event.get("event") == "webview_security_settings_failed"]
    if len(security) != 2 or security_failed:
        raise RuntimeError(f"WebView security settings were not verified for both launches.\n{benchmark.stdout}")
    if len(exited) != 2 or len(cleaned) != 2 or timed_out:
        raise RuntimeError(
            f"WebView cleanup evidence mismatch: handlers_removed={len(exited)}, "
            f"profiles_deleted={len(cleaned)}, timeouts={len(timed_out)}.\n{benchmark.stdout}"
        )
    pids = {event.get("pid") for event in cleaned if isinstance(event.get("pid"), int)}
    leftovers = [
        str(path) for pid in pids
        for path in Path(os.environ["TEMP"]).glob(f"fwmigrate-wv2-{pid}-*")
        if path.is_dir()
    ]
    if leftovers:
        raise RuntimeError(f"WebView profile cleanup left directories after reporting success: {leftovers}")
    for process in psutil.process_iter(("exe",)):
        try:
            executable = process.info["exe"]
            if executable and Path(executable).resolve().is_relative_to(stage.resolve()):
                raise RuntimeError(f"Staged WebView acceptance left a process running: {executable}")
        except (psutil.Error, OSError):
            continue
    summary = json.loads((report_dir / "startup-benchmark.json").read_text(encoding="utf-8"))["summary"]
    evidence = {
        "run_id": run_id,
        "runs": 2,
        "browser_exit_handlers_removed": len(exited),
        "profiles_deleted_and_absent": len(cleaned),
        "cleanup_timeouts": len(timed_out),
        "summary": summary,
    }
    evidence_dir = ROOT / "installer/acceptance-build/native-update-acceptance-results"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    (evidence_dir / f"{run_id}-webview.json").write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    shutil.rmtree(Path(os.environ["LOCALAPPDATA"]) / state_suffix, ignore_errors=True)
    return evidence


def run_health_only_acceptance(compiler: str) -> dict[str, object]:
    run_id = str(uuid.uuid4()).upper()
    state_suffix = "NativeTest" + run_id
    install_dir = Path(os.environ["LOCALAPPDATA"]) / "Programs" / f"Firewall Migration Tool Native Acceptance {run_id[:8]}"
    assert_isolated_target(install_dir, run_id)
    with tempfile.TemporaryDirectory(prefix="fwmigrate-health-acceptance-") as temporary:
        root = Path(temporary)
        key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        compile_acceptance_binaries(root, compiler, key, "0.0.18", run_id, health_timeout_ms=10_000)
        installer_a = build_installer(root, "0.0.18", run_id, root / "packages")
        compile_acceptance_binaries(root, compiler, key, "0.0.20", run_id, health_timeout_ms=10_000)
        installer_c = build_installer(root, "0.0.20", run_id, root / "packages", broken_frontend=True)
        install_disposable(installer_a, install_dir)
        cleanup_callback = lambda: cleanup_failed_acceptance(run_id, install_dir, state_suffix)
        atexit.register(cleanup_callback)
        os.environ["FWMIGRATE_TEST_UPDATE_FIXTURE_DIR"] = str(root / "fixtures")
        os.environ["FWMIGRATE_TEST_AUTO_UPDATE"] = "1"
        launcher = install_dir / "FirewallMigrationTool.exe"
        helper = install_dir / "FirewallMigrationToolUpdater.exe"
        before = (file_sha256(launcher), file_sha256(helper))
        updates = Path(os.environ["LOCALAPPDATA"]) / state_suffix / "updates"
        shutil.rmtree(updates, ignore_errors=True)
        log = Path(os.environ["LOCALAPPDATA"]) / state_suffix / "logs/desktop-events.jsonl"
        if log.exists():
            log.unlink()
        write_fixture(root, "0.0.20", installer_c, key)
        subprocess.Popen([str(launcher)], cwd=install_dir, env=os.environ.copy())
        attempt = wait_for_update(state_suffix, "rollback-terminal", timeout=90)
        transaction = json.loads((attempt / "transaction.json").read_text(encoding="utf-8"))
        if transaction.get("state") != "rolled_back":
            close_attempt_helper(attempt)
            raise RuntimeError(f"Disposable health rollback failed at {transaction.get('failure_stage')}.")
        if registered_version(run_id) != "0.0.18" or before != (file_sha256(launcher), file_sha256(helper)):
            close_attempt_helper(attempt)
            raise RuntimeError("Disposable health rollback did not restore A binaries and registry version.")
        restored_version = registered_version(run_id)
        close_attempt_helper(attempt)
        cleanup_disposable(run_id, install_dir, state_suffix)
        atexit.unregister(cleanup_callback)
        return {"run_id": run_id, "state": transaction["state"], "failure_stage": transaction["failure_stage"],
                "version": restored_version, "binary_hashes_restored": True}


def quit_disposable_app(app_data_suffix: str, timeout: float = 15) -> None:
    import ctypes
    from ctypes import wintypes
    import psutil

    class_name = app_data_suffix + "MainWindow"
    user32 = ctypes.windll.user32
    callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.EnumWindows.argtypes = [callback_type, wintypes.LPARAM]
    user32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.IsWindowVisible.argtypes = [wintypes.HWND]
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.SendMessageTimeoutW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM,
                                           wintypes.UINT, wintypes.UINT, ctypes.c_void_p]
    targets: list[tuple[int, int]] = []

    @callback_type
    def visit(hwnd: int, _unused: int) -> bool:
        title = ctypes.create_unicode_buffer(256)
        user32.GetClassNameW(hwnd, title, len(title))
        if title.value == class_name and user32.IsWindowVisible(hwnd):
            pid = wintypes.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            targets.append((hwnd, pid.value))
        return True

    user32.EnumWindows(visit, 0)
    for hwnd, pid in targets:
        try:
            process = psutil.Process(pid)
            if Path(process.exe()).name.lower() == "firewallmigrationtool.exe":
                user32.SendMessageTimeoutW(hwnd, 0x0111, 40002, 0, 0x0002, 2000, None)
                process.wait(timeout=timeout)
        except (psutil.Error, TimeoutError):
            continue


def verify_disposable_window_lifecycle(install_dir: Path, state_suffix: str, log: Path) -> None:
    """Exercise resize, maximize, save and restore on this run's own window."""
    import ctypes
    from ctypes import wintypes
    import psutil

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.EnumWindows.argtypes = [callback_type, wintypes.LPARAM]
    user32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.IsWindowVisible.argtypes = [wintypes.HWND]
    user32.IsZoomed.argtypes = [wintypes.HWND]
    user32.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
    user32.GetDpiForWindow.argtypes = [wintypes.HWND]
    user32.MonitorFromWindow.argtypes = [wintypes.HWND, wintypes.DWORD]
    user32.MonitorFromWindow.restype = wintypes.HMONITOR
    user32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
    user32.SetWindowPos.argtypes = [wintypes.HWND, wintypes.HWND, ctypes.c_int, ctypes.c_int,
                                   ctypes.c_int, ctypes.c_int, wintypes.UINT]
    user32.SetThreadDpiAwarenessContext.argtypes = [ctypes.c_void_p]
    user32.SetThreadDpiAwarenessContext.restype = ctypes.c_void_p

    class MONITORINFO(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("rcMonitor", wintypes.RECT),
            ("rcWork", wintypes.RECT),
            ("dwFlags", wintypes.DWORD),
        ]

    user32.GetMonitorInfoW.argtypes = [wintypes.HMONITOR, ctypes.POINTER(MONITORINFO)]
    user32.GetMonitorInfoW.restype = wintypes.BOOL
    previous_dpi = user32.SetThreadDpiAwarenessContext(ctypes.c_void_p(-4))
    if not previous_dpi:
        raise ctypes.WinError(ctypes.get_last_error())

    def find_window() -> int:
        matches: list[int] = []

        @callback_type
        def visit(hwnd: int, _unused: int) -> bool:
            name = ctypes.create_unicode_buffer(256)
            user32.GetClassNameW(hwnd, name, len(name))
            if name.value != state_suffix + "MainWindow" or not user32.IsWindowVisible(hwnd):
                return True
            pid = wintypes.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            try:
                if Path(psutil.Process(pid.value).exe()).resolve() == (install_dir / "FirewallMigrationTool.exe").resolve():
                    matches.append(hwnd)
            except (psutil.Error, OSError):
                pass
            return True

        user32.EnumWindows(visit, 0)
        if len(matches) != 1:
            raise RuntimeError(f"Expected one isolated native window, found {len(matches)}.")
        return matches[0]

    def rect(hwnd: int) -> tuple[int, int]:
        bounds = wintypes.RECT()
        if not user32.GetWindowRect(hwnd, ctypes.byref(bounds)):
            raise ctypes.WinError(ctypes.get_last_error())
        return bounds.right - bounds.left, bounds.bottom - bounds.top

    def wait_until(check, description: str) -> None:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if check():
                return
            time.sleep(0.1)
        raise RuntimeError(f"Isolated native window did not reach {description}; "
                           f"size={rect(hwnd)}, target={target}, maximized={bool(user32.IsZoomed(hwnd))}.")

    try:
        hwnd = find_window()
        dpi = user32.GetDpiForWindow(hwnd) or 96
        width, height = rect(hwnd)
        # Match window_manager.cpp WM_GETMINMAXINFO MulDiv(800/600, dpi, 96).
        min_width = (800 * dpi + 48) // 96
        min_height = (600 * dpi + 48) // 96
        monitor = user32.MonitorFromWindow(hwnd, 2)  # MONITOR_DEFAULTTONEAREST
        info = MONITORINFO(cbSize=ctypes.sizeof(MONITORINFO))
        if not monitor or not user32.GetMonitorInfoW(monitor, ctypes.byref(info)):
            raise ctypes.WinError(ctypes.get_last_error())
        work_width = info.rcWork.right - info.rcWork.left
        work_height = info.rcWork.bottom - info.rcWork.top
        delta = max(1, round(40 * dpi / 96))

        def pick_axis(current: int, minimum: int, work_limit: int) -> int:
            upper = max(minimum, work_limit)
            shrunk = current - delta
            if shrunk >= minimum:
                return shrunk
            grown = min(upper, max(minimum, current + delta))
            if grown != current:
                return grown
            return minimum

        target = (
            pick_axis(width, min_width, work_width),
            pick_axis(height, min_height, work_height),
        )
        if target == (width, height):
            raise RuntimeError(
                f"Could not compute a resized target from {(width, height)} within "
                f"min={(min_width, min_height)} and work_area={(work_width, work_height)}."
            )
        tolerance = max(4, round(4 * dpi / 96))
        def matches_size() -> bool:
            return all(abs(actual - expected) <= tolerance for actual, expected in zip(rect(hwnd), target))

        if not user32.SetWindowPos(hwnd, None, 0, 0, *target, 0x0002 | 0x0004 | 0x0010):
            raise ctypes.WinError(ctypes.get_last_error())
        wait_until(matches_size, "the requested size")
        target = rect(hwnd)
        user32.ShowWindow(hwnd, 3)  # SW_MAXIMIZE
        wait_until(lambda: bool(user32.IsZoomed(hwnd)), "maximized state")
        user32.ShowWindow(hwnd, 9)  # SW_RESTORE
        wait_until(lambda: not user32.IsZoomed(hwnd) and matches_size(), "restored state")
        quit_disposable_app(state_suffix)
        state_path = Path(os.environ["LOCALAPPDATA"]) / state_suffix / "window_state.json"
        state = json.loads(state_path.read_text(encoding="utf-8"))
        if state.get("maximized") or any(abs(state[key] - round(value * 96 / dpi)) > 1
                                         for key, value in zip(("width", "height"), target)):
            raise RuntimeError("Isolated native window did not save its logical size.")
        if log.exists():
            log.unlink()
        env = os.environ.copy()
        env.pop("FWMIGRATE_TEST_AUTO_UPDATE", None)
        subprocess.Popen([str(install_dir / "FirewallMigrationTool.exe")], cwd=install_dir, env=env)
        wait_for_log_event(log, "authenticated_api_ready", timeout=60)
        wait_for_log_event(log, "frontend_shell_interactive", timeout=60)
        restored = find_window()
        if any(abs(actual - expected) > 2 for actual, expected in zip(rect(restored), target)):
            raise RuntimeError("Isolated native window did not restore its saved size.")
        verify_disposable_backend_recovery(install_dir, restored, log)
        quit_disposable_app(state_suffix)
    finally:
        user32.SetThreadDpiAwarenessContext(previous_dpi)


def verify_disposable_backend_recovery(install_dir: Path, owner: int, log: Path) -> None:
    """Stop only the isolated backend and verify the native host starts it again."""
    import ctypes
    from ctypes import wintypes
    import psutil

    backend = (install_dir / "backend/fwmigrate-server.exe").resolve()
    def backend_processes() -> list:
        matches = []
        for process in psutil.process_iter(("exe",)):
            try:
                if process.info["exe"] and Path(process.info["exe"]).resolve() == backend:
                    matches.append(process)
            except (psutil.Error, OSError):
                continue
        return matches

    processes = backend_processes()
    if len(processes) != 1:
        raise RuntimeError(f"Expected one isolated backend, found {len(processes)}.")
    offset = log.stat().st_size
    processes[0].kill()
    processes[0].wait(timeout=10)
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.EnumWindows.argtypes = [callback_type, wintypes.LPARAM]
    user32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetWindow.argtypes = [wintypes.HWND, wintypes.UINT]
    user32.GetWindow.restype = wintypes.HWND
    user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.IsWindowEnabled.argtypes = [wintypes.HWND]
    user32.GetDlgItem.argtypes = [wintypes.HWND, ctypes.c_int]
    user32.GetDlgItem.restype = wintypes.HWND
    # Three 15-second probes precede the restart. Allow a full startup
    # interval for the replacement backend and its owned recovery notice.
    deadline = time.monotonic() + 105
    click_posted = False
    events = ""
    while time.monotonic() < deadline:
        @callback_type
        def dismiss(hwnd: int, _unused: int) -> bool:
            nonlocal click_posted
            name = ctypes.create_unicode_buffer(256)
            user32.GetClassNameW(hwnd, name, len(name))
            if name.value == "#32770" and user32.GetWindow(hwnd, 4) == owner:  # GW_OWNER
                # Single-button MB_OK MessageBoxW assigns IDCANCEL (2) to the OK button.
                button = user32.GetDlgItem(hwnd, 2) or user32.GetDlgItem(hwnd, 1)
                if button and user32.IsWindowEnabled(button):
                    click_posted = bool(user32.PostMessageW(button, 0x00F5, 0, 0))  # BM_CLICK
            return True

        user32.EnumWindows(dismiss, 0)
        with log.open("rb") as stream:
            stream.seek(offset)
            events = stream.read().decode("utf-8", errors="replace")
        if click_posted and user32.IsWindowEnabled(owner) and all(
            event in events for event in ("backend_recovery_spawned", "backend_http_bound")
        ):
            if len(backend_processes()) != 1:
                raise RuntimeError("Isolated backend recovery left an unexpected process count.")
            return
        time.sleep(0.2)
    raise RuntimeError(
        f"Isolated native backend did not recover. Spawned={'backend_recovery_spawned' in events}, "
        f"bound={'backend_http_bound' in events}, notice click posted={click_posted}, "
        f"owner enabled={bool(user32.IsWindowEnabled(owner))}, backend count={len(backend_processes())}."
    )


def cleanup_disposable(run_id: str, install_dir: Path, state_suffix: str) -> None:
    key_path = rf"Software\Microsoft\Windows\CurrentVersion\Uninstall\{{{run_id}}}_is1"
    current = registered_version(run_id)
    if current is not None:
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path) as key:
            location, _ = winreg.QueryValueEx(key, "InstallLocation")
        if Path(location).resolve() != install_dir.resolve():
            raise RuntimeError("Refusing cleanup because the disposable registration points elsewhere.")
        quit_disposable_app(state_suffix)
        uninstaller = registered_uninstaller(run_id, install_dir)
        if not uninstaller.is_file():
            if install_dir.exists():
                raise RuntimeError("Disposable install has no registered uninstaller; leaving it intact for inspection.")
        else:
            subprocess.run([str(uninstaller), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"],
                           check=True, timeout=120, capture_output=True)
        if registered_version(run_id) is not None:
            if install_dir.exists():
                raise RuntimeError("Disposable uninstall left registration and files; preserving them for inspection.")
            import winreg
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key_path)
    state = Path(os.environ["LOCALAPPDATA"]) / state_suffix
    if state.exists() and state.name == state_suffix and state_suffix.startswith("NativeTest"):
        shutil.rmtree(state)
    if (install_dir.exists() and install_dir.parent.name == "Programs" and
            install_dir.name.startswith("Firewall Migration Tool Native Acceptance ") and
            registered_version(run_id) is None):
        shutil.rmtree(install_dir)


def cleanup_failed_acceptance(run_id: str, install_dir: Path, state_suffix: str) -> None:
    import psutil

    updates = Path(os.environ["LOCALAPPDATA"]) / state_suffix / "updates"
    if updates.is_dir():
        for process in psutil.process_iter(("name", "exe")):
            try:
                executable = process.info["exe"]
                if (process.info["name"] or "").lower() == "firewallmigrationtoolupdater.exe" and executable:
                    if Path(executable).resolve().is_relative_to(updates.resolve()):
                        process.terminate()
                        process.wait(timeout=10)
            except psutil.TimeoutExpired:
                process.kill()
                process.wait(timeout=10)
            except (psutil.Error, OSError):
                continue
    try:
        cleanup_disposable(run_id, install_dir, state_suffix)
        if _ACTIVE_EVIDENCE is not None:
            _ACTIVE_EVIDENCE["cleanup_status"] = "cleaned"
            save_acceptance_evidence()
    except Exception as exc:
        if _ACTIVE_EVIDENCE is not None:
            _ACTIVE_EVIDENCE["cleanup_status"] = "incomplete"
            _ACTIVE_EVIDENCE["cleanup_error_type"] = type(exc).__name__
            save_acceptance_evidence()
        print(f"WARN: isolated acceptance cleanup was incomplete ({type(exc).__name__}).", file=sys.stderr)


def run_verifier(executable: Path, manifest: bytes, signature: bytes, cwd: Path) -> int:
    (cwd / "SHA256SUMS.txt").write_bytes(manifest)
    (cwd / "SHA256SUMS.txt.sig").write_bytes(signature)
    return subprocess.run([str(executable)], cwd=cwd, check=False).returncode


def _run_main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--webview-only", action="store_true", help="Run only the staged WebView shutdown/profile cleanup acceptance")
    parser.add_argument("--health-only", action="store_true", help="Run only signed package failure-health rollback acceptance")
    parser.add_argument("--evidence-dir", type=Path, default=ROOT / "installer/acceptance-build/native-update-acceptance-results",
                        help="Directory for sanitized JSON run evidence")
    args = parser.parse_args()
    global _ACTIVE_EVIDENCE, _ACTIVE_EVIDENCE_PATH
    run_id = str(uuid.uuid4()).upper()
    _ACTIVE_EVIDENCE_PATH = args.evidence_dir / f"{run_id}.json"
    _ACTIVE_EVIDENCE = {
        "schema_version": 1,
        "run_id": run_id,
        "status": "running",
        "phase": "preflight",
        "outcomes": [],
    }
    save_acceptance_evidence()
    compiler = shutil.which("cl.exe")
    if not compiler:
        raise SystemExit("cl.exe was not found. Run from an x64 Visual Studio developer prompt.")
    acceptance_phase("windows_session_preflight")
    require_interactive_windows_session()
    acceptance_passed("interactive_windows_session")

    if args.webview_only:
        acceptance_phase("webview_cleanup")
        with tempfile.TemporaryDirectory(prefix="fwmigrate-webview-acceptance-") as temporary:
            key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
            evidence = run_webview_shutdown_acceptance(Path(temporary), compiler, key)
            print(json.dumps(evidence, indent=2))
        _ACTIVE_EVIDENCE["status"] = "passed"
        acceptance_passed("webview_profiles_deleted")
        acceptance_passed("webview_security_settings_verified")
        return 0
    if args.health_only:
        acceptance_phase("failed_health_rollback")
        result = run_health_only_acceptance(compiler)
        print(json.dumps(result, indent=2))
        _ACTIVE_EVIDENCE["status"] = "passed"
        acceptance_passed("failed_health_rolled_back")
        return 0

    state_suffix = "NativeTest" + run_id
    install_dir = Path(os.environ["LOCALAPPDATA"]) / "Programs" / f"Firewall Migration Tool Native Acceptance {run_id[:8]}"
    assert_isolated_target(install_dir, run_id)

    with tempfile.TemporaryDirectory(prefix="fwmigrate-native-acceptance-") as temporary:
        temp = Path(temporary)
        verifier_root = temp / "trusted"
        source_dir = verifier_root / "tests/tooling"
        native_dir = verifier_root / "scripts/native_launcher"
        source_dir.mkdir(parents=True)
        native_dir.mkdir(parents=True)
        shutil.copy2(VERIFY_SOURCE, source_dir / VERIFY_SOURCE.name)
        shutil.copy2(SIGNATURE_HEADER, native_dir / SIGNATURE_HEADER.name)

        key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        acceptance_phase("build_package_a")
        compile_acceptance_binaries(temp, compiler, key, "0.0.18", run_id, health_timeout_ms=10_000)
        acceptance_phase("native_desktop_contracts")
        verify_native_desktop_contracts(temp, compiler, run_id)
        acceptance_passed("native_desktop_state_and_dialog_cancellation")
        acceptance_passed("native_atomic_transfer_verified")
        installer_a = build_installer(temp, "0.0.18", run_id, temp / "packages")
        acceptance_passed("package_a_built")
        acceptance_phase("build_package_b")
        compile_acceptance_binaries(temp, compiler, key, "0.0.19", run_id)
        installer_b = build_installer(temp, "0.0.19", run_id, temp / "packages")
        acceptance_passed("package_b_built")
        acceptance_phase("build_package_c")
        compile_acceptance_binaries(temp, compiler, key, "0.0.20", run_id, health_timeout_ms=10_000)
        installer_c = build_installer(temp, "0.0.20", run_id, temp / "packages", broken_frontend=True)
        acceptance_passed("package_c_built")
        if installer_a.stat().st_size <= 0 or installer_b.stat().st_size <= 0:
            raise RuntimeError("A/B acceptance packages are empty.")

        acceptance_phase("install_package_a")
        install_disposable(installer_a, install_dir)
        if registered_version(run_id) != "0.0.18":
            raise RuntimeError("Disposable A installer did not register version 0.0.18.")
        acceptance_passed("isolated_a_installed")
        cleanup_callback = lambda: cleanup_failed_acceptance(run_id, install_dir, state_suffix)
        atexit.register(cleanup_callback)
        if Path(os.environ["LOCALAPPDATA"]) / state_suffix in existing_install_locations():
            raise RuntimeError("Disposable update state unexpectedly overlaps an installed application.")

        os.environ["FWMIGRATE_TEST_UPDATE_FIXTURE_DIR"] = str(temp / "fixtures")
        write_fixture(temp, "0.0.19", installer_b, key)
        launcher = install_dir / "FirewallMigrationTool.exe"
        log = Path(os.environ["LOCALAPPDATA"]) / state_suffix / "logs/desktop-events.jsonl"
        acceptance_phase("manual_installer_shutdown")
        verify_manual_installer_shutdown(installer_a, install_dir, state_suffix, log)
        acceptance_passed("manual_installer_visible_and_tray_shutdown")
        acceptance_passed("manual_installer_verified_timeout_fallback")
        os.environ["FWMIGRATE_TEST_AUTO_UPDATE"] = "1"
        if log.exists():
            log.unlink()
        subprocess.Popen([str(launcher)], cwd=install_dir, env=os.environ.copy())
        attempt = wait_for_update(state_suffix, "healthy", timeout=150)
        if not attempt or registered_version(run_id) != "0.0.19":
            raise RuntimeError("Disposable signed update did not reach healthy B version 0.0.19.")
        if not (install_dir / "FirewallMigrationTool.exe").is_file():
            raise RuntimeError("Disposable B launcher is missing after update.")
        acceptance_passed("signed_b_healthy")
        print("PASS: installed isolated A 0.0.18, signed actual B installer bytes, and observed native updater transaction healthy at 0.0.19.")
        acceptance_phase("native_window_lifecycle")
        verify_disposable_window_lifecycle(install_dir, state_suffix, log)
        acceptance_passed("native_window_geometry_restored")
        acceptance_passed("native_backend_recovery_verified")

        # Reinstall A before each rejection case. All binaries and state remain
        # under the unique test AppId, install directory, and data folder.
        uninstaller = registered_uninstaller(run_id, install_dir)
        if uninstaller.is_file():
            subprocess.run([str(uninstaller), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"],
                           check=True, timeout=120, capture_output=True)
        for mode, expected_event in (
            ("invalid-signature", "update_signature_rejected"),
            ("tampered-manifest", "update_signature_rejected"),
            ("unrelated-key", "update_signature_rejected"),
            ("tampered-installer", "update_checksum_rejected"),
        ):
            acceptance_phase("reject_" + mode.replace("-", "_"))
            install_disposable(installer_a, install_dir)
            if registered_version(run_id) != "0.0.18":
                raise RuntimeError(f"Disposable A reinstall failed before {mode}.")
            updates = Path(os.environ["LOCALAPPDATA"]) / state_suffix / "updates"
            shutil.rmtree(updates, ignore_errors=True)
            if log.exists():
                log.unlink()
            write_fixture(temp, "0.0.19", installer_b, key, mode)
            subprocess.Popen([str(launcher)], cwd=install_dir, env=os.environ.copy())
            wait_for_update(state_suffix, "rejected", timeout=45)
            if not log.is_file() or expected_event not in log.read_text(encoding="utf-8", errors="replace"):
                raise RuntimeError(f"Native updater did not record expected {expected_event} for {mode}.")
            if registered_version(run_id) != "0.0.18":
                raise RuntimeError(f"Rejected {mode} changed the installed app version.")
            acceptance_passed({
                "invalid-signature": "invalid_signature_rejected",
                "tampered-manifest": "tampered_manifest_rejected",
                "unrelated-key": "unrelated_key_rejected",
                "tampered-installer": "same_size_installer_tamper_rejected",
            }[mode])
            print(f"PASS: native updater rejected {mode} and preserved A 0.0.18.")
            quit_disposable_app(state_suffix)
            uninstaller = registered_uninstaller(run_id, install_dir)
            subprocess.run([str(uninstaller), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"],
                           check=True, timeout=120, capture_output=True)

        # Kill only the staged updater while it is at the real installing state.
        acceptance_phase("controlled_interruption")
        install_disposable(installer_a, install_dir)
        updates = Path(os.environ["LOCALAPPDATA"]) / state_suffix / "updates"
        shutil.rmtree(updates, ignore_errors=True)
        if log.exists():
            log.unlink()
        write_fixture(temp, "0.0.19", installer_b, key)
        os.environ["FWMIGRATE_TEST_PAUSE_BEFORE_SETUP"] = "1"
        subprocess.Popen([str(launcher)], cwd=install_dir, env=os.environ.copy())
        interrupted_attempt = wait_for_update(state_suffix, "installing", timeout=60)
        if not interrupted_attempt:
            raise RuntimeError("Updater did not reach the controlled interruption boundary.")
        terminate_attempt_helper(interrupted_attempt)
        interrupted_state = json.loads((interrupted_attempt / "transaction.json").read_text(encoding="utf-8"))
        if interrupted_state.get("state") != "installing":
            raise RuntimeError("Interrupted test did not leave an installing transaction for recovery.")
        os.environ.pop("FWMIGRATE_TEST_PAUSE_BEFORE_SETUP", None)
        os.environ.pop("FWMIGRATE_TEST_AUTO_UPDATE", None)
        if log.exists():
            log.unlink()
        # Hold a real Windows reader open without delete sharing to force the
        # same transient atomic-replacement conflict as a polling monitor.
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        create_file = kernel32.CreateFileW
        create_file.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
            wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
        ]
        create_file.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        reader = create_file(
            str(interrupted_attempt / "transaction.json"),
            0x80000000,  # GENERIC_READ
            0x00000003,  # FILE_SHARE_READ | FILE_SHARE_WRITE (not DELETE)
            None, 3, 0x80, None,  # OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL
        )
        if reader == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            subprocess.Popen([str(launcher)], cwd=install_dir, env=os.environ.copy())
            wait_for_log_event(log, "transaction_replace_retry", timeout=30)
        finally:
            kernel32.CloseHandle(reader)
        recovered_attempt = wait_for_update(
            state_suffix, "healthy", timeout=180, expected_attempt=interrupted_attempt,
        )
        if not recovered_attempt or registered_version(run_id) != "0.0.19":
            raise RuntimeError("Startup recovery did not complete the interrupted signed update.")
        if disposable_process_counts(install_dir) != (1, 1):
            raise RuntimeError(f"Recovery left duplicate or missing app processes: {disposable_process_counts(install_dir)}")
        acceptance_passed("interrupted_install_recovered")
        acceptance_passed("single_launcher_backend_after_recovery")
        print("PASS: killed the isolated updater at installing; next launcher startup recovered to healthy B 0.0.19 with one launcher/backend.")
        quit_disposable_app(state_suffix)
        subprocess.run([str(registered_uninstaller(run_id, install_dir)), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"],
                       check=True, timeout=120, capture_output=True)

        # A real signed C package installs, but its blank frontend cannot satisfy
        # the native render/API health event; the native helper must roll it back.
        acceptance_phase("failed_health_rollback")
        install_disposable(installer_a, install_dir)
        launcher_hash_before = file_sha256(launcher)
        helper_hash_before = file_sha256(install_dir / "FirewallMigrationToolUpdater.exe")
        updates = Path(os.environ["LOCALAPPDATA"]) / state_suffix / "updates"
        shutil.rmtree(updates, ignore_errors=True)
        if log.exists():
            log.unlink()
        os.environ["FWMIGRATE_TEST_AUTO_UPDATE"] = "1"
        write_fixture(temp, "0.0.20", installer_c, key)
        subprocess.Popen([str(launcher)], cwd=install_dir, env=os.environ.copy())
        failed_attempt = wait_for_update(state_suffix, "rolled_back", timeout=120)
        if not failed_attempt:
            raise RuntimeError("Failed-health test did not produce a rollback transaction.")
        if registered_version(run_id) != "0.0.18":
            raise RuntimeError(f"Rollback left registered version {registered_version(run_id)!r}, expected 0.0.18.")
        if file_sha256(launcher) != launcher_hash_before or file_sha256(install_dir / "FirewallMigrationToolUpdater.exe") != helper_hash_before:
            raise RuntimeError("Rollback did not restore the A launcher and updater binaries byte-for-byte.")
        close_attempt_helper(failed_attempt)
        if log.exists():
            log.unlink()
        subprocess.Popen([str(launcher)], cwd=install_dir, env=os.environ.copy())
        wait_for_log_event(log, "authenticated_api_ready", timeout=45)
        if registered_version(run_id) != "0.0.18":
            raise RuntimeError("Restored A did not retain its registered version after relaunch.")
        acceptance_passed("failed_health_rolled_back")
        acceptance_passed("registry_version_restored")
        acceptance_passed("restored_a_api_ready")
        print("PASS: signed C 0.0.20 failed native health; rollback restored A binary hashes and registry version; restored A relaunched to API ready.")
        quit_disposable_app(state_suffix)
        subprocess.run([str(registered_uninstaller(run_id, install_dir)), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"],
                       check=True, timeout=120, capture_output=True)

        _ACTIVE_EVIDENCE.update({
            "package_versions": ["0.0.18", "0.0.19", "0.0.20"],
            "package_sha256": {
                "a": hashlib.sha256(installer_a.read_bytes()).hexdigest(),
                "b": hashlib.sha256(installer_b.read_bytes()).hexdigest(),
            },
        })
        acceptance_phase("native_verifier_negative_cases")
        cleanup_disposable(run_id, install_dir, state_suffix)
        atexit.unregister(cleanup_callback)
        assert_no_disposable_processes(install_dir, state_suffix)
        if (Path(os.environ["LOCALAPPDATA"]) / state_suffix).exists() or registered_version(run_id) is not None:
            raise RuntimeError("Disposable acceptance cleanup left test state or registration behind.")
        _ACTIVE_EVIDENCE["cleanup_status"] = "cleaned"
        save_acceptance_evidence()
        print(f"Evidence saved: {_ACTIVE_EVIDENCE_PATH}")

        trusted_exe = temp / "trusted-verifier.exe"
        installer_bytes = installer_b.read_bytes()
        manifest = f"{hashlib.sha256(installer_bytes).hexdigest()}  {installer_b.name}\n".encode()
        signature = sign(key, manifest)
        (native_dir / "update_manifest_public_key.h").write_text(public_header(key), encoding="ascii")
        compile_verifier(verifier_root, compiler, trusted_exe)
        if run_verifier(trusted_exe, manifest, signature, temp):
            raise SystemExit("Native verifier rejected a valid ephemeral signature.")
        if run_verifier(trusted_exe, manifest + b"#changed\n", signature, temp) == 0:
            raise SystemExit("Native verifier accepted a changed manifest.")
        changed_signature = bytearray(signature)
        changed_signature[0] = ord("A") if changed_signature[0] != ord("A") else ord("B")
        if run_verifier(trusted_exe, manifest, bytes(changed_signature), temp) == 0:
            raise SystemExit("Native verifier accepted a changed signature.")

        unrelated = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        (native_dir / "update_manifest_public_key.h").write_text(public_header(unrelated), encoding="ascii")
        unrelated_exe = temp / "unrelated-verifier.exe"
        compile_verifier(verifier_root, compiler, unrelated_exe)
        if run_verifier(unrelated_exe, manifest, signature, temp) == 0:
            raise SystemExit("Native verifier accepted a signature from an unrelated key.")

        if hashlib.sha256(installer_bytes + b"tampered").hexdigest().encode() in manifest.split():
            raise SystemExit("Synthetic installer digest check failed to detect tampering.")
        acceptance_passed("native_verifier_valid_and_negative_cases")

        acceptance_phase("webview_cleanup")
        webview_result = run_webview_shutdown_acceptance(temp, compiler, key)
        acceptance_passed("webview_profiles_deleted")
        acceptance_passed("webview_security_settings_verified")
        print(
            "PASS: WebView BrowserProcessExited handler was removed, both temporary profiles were deleted, "
            f"and no cleanup timeout was recorded across {webview_result['runs']} staged launches."
        )

    acceptance_passed("isolated_ephemeral_test_key_used")
    if _ACTIVE_EVIDENCE is not None:
        _ACTIVE_EVIDENCE["status"] = "passed"
        _ACTIVE_EVIDENCE.pop("phase", None)
    save_acceptance_evidence()
    print("PASS: disposable acceptance launcher, updater, and native verifier compiled with the same ephemeral RSA-3072 public key. The verifier rejected changed manifest, signature, and unrelated key; synthetic installer tampering changed its digest.")
    return 0


def main() -> int:
    try:
        return _run_main()
    except BaseException as exc:
        if _ACTIVE_EVIDENCE is not None:
            _ACTIVE_EVIDENCE["status"] = "failed"
            _ACTIVE_EVIDENCE["error_type"] = type(exc).__name__
            _ACTIVE_EVIDENCE["failed_phase"] = _ACTIVE_EVIDENCE.pop("phase", "unknown")
            save_acceptance_evidence()
            print(f"FAIL: packaged desktop acceptance failed during {_ACTIVE_EVIDENCE['failed_phase']} ({type(exc).__name__}).", file=sys.stderr)
            detail = str(exc).strip()
            if detail:
                print(detail[-12000:], file=sys.stderr)
        if isinstance(exc, SystemExit):
            return int(exc.code) if isinstance(exc.code, int) else 1
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
