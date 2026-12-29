from pathlib import Path
import re

import pytest

pytestmark = pytest.mark.packaging

from scripts.release.generate_checksums import generate_checksums


INSTALLER_SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "installer" / "FirewallMigrationTool.iss"


def test_manual_installer_uses_restart_manager_close_behavior() -> None:
    source = INSTALLER_SCRIPT.read_text(encoding="utf-8")

    assert re.search(r"(?m)^CloseApplications=yes\s*$", source)
    assert not re.search(r"(?mi)^CloseApplications=force\s*$", source)


def test_installer_keeps_stable_app_id_default_and_allows_isolated_acceptance_id() -> None:
    source = INSTALLER_SCRIPT.read_text(encoding="utf-8")

    assert re.search(r'(?m)^\s*#define AppId "\{\{8F6A2E54-9C1D-4E7A-B3C2-5A4D7E9F1B02\}"\s*$', source)
    assert re.search(r'(?m)^\s*#define AppId "\{\{2D73103D-8AB9-4D7A-95E4-2FE3C069A8F1\}"\s*$', source)
    assert re.search(r"(?m)^AppId=\{#AppId\}\s*$", source)
    assert r'#define AppInstallDir "{autopf}\" + AppDisplayName' in source
    assert "DefaultDirName={#AppInstallDir}" in source
    assert re.search(r'(?m)^  #define AppInstallDir "\{localappdata\}\\Programs\\Firewall Migration Tool Acceptance"$', source)
    assert re.search(r'(?m)^  #define AppDisplayName "Firewall Migration Tool Acceptance"$', source)
    assert re.search(r'(?m)^#if Str\(AcceptanceBuild\) != "1"$', source)
    assert "[Icons]" in source and "[Run]" in source
    assert "Flags: nowait postinstall skipifsilent" in source


def _read_native_launcher_sources(*rel_paths: str) -> str:
    native_dir = INSTALLER_SCRIPT.parents[1] / "native_launcher"
    return "\n".join((native_dir / rel).read_text(encoding="utf-8") for rel in rel_paths)


def test_acceptance_build_isolates_shortcuts_native_state_and_build_outputs() -> None:
    installer = INSTALLER_SCRIPT.read_text(encoding="utf-8")
    launcher = _read_native_launcher_sources("utilities/paths.h")
    helper = _read_native_launcher_sources("updater/updater_context.h")
    entrypoint = (INSTALLER_SCRIPT.parents[2] / "scripts/build/desktop.ps1").read_text(encoding="utf-8")
    pipeline = (INSTALLER_SCRIPT.parents[2] / "scripts/build/desktop-pipeline.cmd").read_text(encoding="utf-8")

    assert 'AppInstallDir "{localappdata}\\Programs\\Firewall Migration Tool Acceptance"' in installer
    assert "OutputBaseFilename=FirewallMigrationTool-Acceptance-Setup-{#AppVersion}" in installer
    assert '#if Str(AcceptanceBuild) != "1"' in installer
    assert 'kWindowClassName[] = L"FirewallMigrationToolAcceptanceMainWindow"' in launcher
    assert 'kAppDataFolder[] = L"FirewallMigrationToolAcceptance"' in launcher
    assert 'FWMIGRATE_ACCEPTANCE_BUILD' in helper
    assert "desktop-pipeline.cmd" in entrypoint
    assert 'FWMIGRATE_ACCEPTANCE_BUILD' in pipeline and 'installer\\acceptance-build' in pipeline


def test_canonical_desktop_entrypoint_uses_three_hybrid_build_modes() -> None:
    entrypoint = (INSTALLER_SCRIPT.parents[2] / "scripts/build/desktop.ps1").read_text(encoding="utf-8")
    root = INSTALLER_SCRIPT.parents[2]
    pipeline = (root / "scripts/build/desktop-pipeline.cmd").read_text(encoding="utf-8")
    iss = INSTALLER_SCRIPT.read_text(encoding="utf-8")
    assert "desktop-pipeline.cmd" in entrypoint
    assert "fast" in pipeline and "production" in pipeline and "release" in pipeline
    assert "Compression=lzma2/fast" in iss
    assert "FastCompression" not in iss and "FastCompression" not in pipeline
    assert "ultra64" not in iss
    assert "--run-pyinstaller" in pipeline
    assert "native_launcher_sources.rsp" in pipeline
    assert "native_updater_sources.rsp" in pipeline
    assert not (root / "Build Desktop App (Nuitka).bat").exists()
    assert not (root / "Build Desktop App.bat").exists()
    for manifest in ("native_launcher_sources.rsp", "native_updater_sources.rsp"):
        for line in (root / "scripts/build" / manifest).read_text(encoding="utf-8").splitlines():
            source = line.strip('"').replace("\\", "/")
            assert (root / source).is_file(), f"Missing native source listed by {manifest}: {source}"


def test_checksum_generation_fails_closed_and_hashes_final_installer(tmp_path: Path) -> None:
    (tmp_path / "FirewallMigrationTool-Setup-1.2.3.exe").write_bytes(b"installer")
    manifest = generate_checksums(tmp_path, "FirewallMigrationTool-Setup-*.exe", "SHA256SUMS.txt")
    line = manifest.read_text(encoding="utf-8").strip()
    assert line.endswith("  FirewallMigrationTool-Setup-1.2.3.exe")
    assert len(line.split("  ", 1)[0]) == 64
    with pytest.raises(FileNotFoundError):
        generate_checksums(tmp_path, "missing-*.exe", "empty.txt")


def test_native_fixture_transport_is_compile_time_only_and_shutdown_is_bounded() -> None:
    release_client = _read_native_launcher_sources("updater/release_client.cpp")
    app_context = _read_native_launcher_sources("app_context.h")
    window_manager = _read_native_launcher_sources("window/window_manager.cpp")
    webview_host = _read_native_launcher_sources("webview/webview_host.cpp")

    assert "#ifdef FWMIGRATE_TEST_UPDATE_FIXTURE" in release_client
    assert 'FWMIGRATE_TEST_UPDATE_FIXTURE_DIR' in release_client
    assert "#else\n    if (path.empty() || path[0] != '/'" in release_client
    assert "constexpr DWORD kWebViewShutdownWaitMs = 10'000;" in app_context
    assert "WaitForSingleObject(browserExited, kWebViewShutdownWaitMs)" in window_manager
    assert "remove_BrowserProcessExited(app.browser_process_exit_token)" in webview_host
    assert webview_host.index("remove_BrowserProcessExited(app.browser_process_exit_token)") < webview_host.index("app.webview_env->Release();")
    assert "const bool remains = fs::exists(app.webview_user_data_dir, ec);" in webview_host


def test_native_updater_embeds_and_draws_shared_application_icon() -> None:
    root = INSTALLER_SCRIPT.parents[2]
    native = root / "scripts/native_launcher"
    resource = (native / "updater_resource.rc").read_text(encoding="utf-8")
    pipeline = (root / "scripts/build/desktop-pipeline.cmd").read_text(encoding="utf-8")
    window = (native / "updater/updater_window.cpp").read_text(encoding="utf-8")
    assert '1 ICON "../assets/app.ico"' in resource
    assert 'FirewallMigrationToolUpdater.exe' in resource
    assert 'desktop_version.h' in resource
    assert (native / "../assets/app.ico").is_file()
    assert 'updater_resource.rc' in pipeline
    assert '@scripts\\build\\native_updater_sources.rsp "%NATIVE_OBJ_DIR%\\updater_resource.res" /link' in pipeline
    assert 'DrawIconEx(drawDc' in window
    assert 'LoadImageW(instance, MAKEINTRESOURCEW(1)' in window
    assert 'ScaleDpi(32, dpi)' in window
    assert 'RebuildIcons(hwnd, g_state.window_dpi);' in window
    assert 'ReleaseIcon(g_state.brand_icon);' in window


def test_manual_installer_checks_verified_processes_before_file_replacement() -> None:
    source = INSTALLER_SCRIPT.read_text(encoding="utf-8")
    window = _read_native_launcher_sources("window/window_manager.cpp")
    assert "function PrepareToInstall(var NeedsRestart: Boolean): String;" in source
    assert "QueryFullProcessImageNameW@kernel32.dll" in source
    assert "CompareText(InstallerProcessImage(Handle), ExpectedPath) <> 0" in source
    assert "OwnerPid <> Pid" in source
    assert "WaitInstallerProcess(Handle, 25000)" in source
    assert "TerminateInstallerProcess(Handle, 1067)" in source
    assert "CloseInstalledProcesses(LauncherPath, True, Approved, True)" in source
    assert "CloseInstalledProcesses(BackendPath, False, Approved, True)" in source
    assert "CloseApplicationsFilter=*.exe,*.dll,*.pyd" in source
    assert "case WM_QUERYENDSESSION:" in window
    assert "lparam & ENDSESSION_CLOSEAPP" in window
    assert 'RecordDiagnosticEvent("installer_shutdown_requested")' in window
    assert "app->installation_shutdown && app->job_object" in window
    assert "!app->force_quit" in window


def test_installer_pascal_character_literals_do_not_start_preprocessor_lines() -> None:
    source = INSTALLER_SCRIPT.read_text(encoding="utf-8")
    assert not re.search(r"(?m)^[ \t]*#\d", source)
