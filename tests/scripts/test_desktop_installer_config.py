from pathlib import Path
import re

import pytest

pytestmark = pytest.mark.packaging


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
    build_scripts = [
        (INSTALLER_SCRIPT.parents[2] / "Build Desktop App.bat").read_text(encoding="utf-8"),
        (INSTALLER_SCRIPT.parents[2] / "Build Desktop App (Nuitka).bat").read_text(encoding="utf-8"),
    ]

    assert 'AppInstallDir "{localappdata}\\Programs\\Firewall Migration Tool Acceptance"' in installer
    assert "OutputBaseFilename=FirewallMigrationTool-Acceptance-Setup-{#AppVersion}" in installer
    assert '#if Str(AcceptanceBuild) != "1"' in installer
    assert 'kWindowClassName[] = L"FirewallMigrationToolAcceptanceMainWindow"' in launcher
    assert 'kAppDataFolder[] = L"FirewallMigrationToolAcceptance"' in launcher
    assert 'FWMIGRATE_ACCEPTANCE_BUILD' in helper
    assert all('FWMIGRATE_ACCEPTANCE_BUILD' in script and 'installer\\acceptance-build' in script for script in build_scripts)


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
