#include "updater/rollback.h"
#include "updater/transaction.h"
#include "updater/updater_context.h"
#include "updater/updater_window.h"
#include "update_manifest_signature.h"

#include <commctrl.h>
#include <shellapi.h>

#include <algorithm>
#include <filesystem>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

namespace {

using namespace fwmigrate::updater;

void RunUpdate() {
    const fs::path installer = fs::path(g_state.attempt_dir) / fs::path(g_state.setup_path);
    g_state.log_path = fs::path(g_state.attempt_dir).append(L"setup.log").wstring();
    g_state.update_stage = L"verify_installer_digest";
    const std::string handoff = ReadText(fs::path(g_state.attempt_dir) / L"handoff.json");
    const std::wstring recordedDigest = JsonString(handoff, "sha256");
    const std::string manifest = ReadText(fs::path(g_state.attempt_dir) / L"SHA256SUMS.txt");
    const std::string manifestSignature = ReadText(fs::path(g_state.attempt_dir) / L"SHA256SUMS.txt.sig");
    if (manifest.empty() || manifest.size() > 1024 * 1024 || !VerifySignedUpdateManifest(manifest, manifestSignature)) {
        ShowFailure(L"Update verification failed."); return;
    }
    const std::string manifestDigest = ManifestDigest(manifest, AsciiFromWide(fs::path(g_state.setup_path).filename().wstring()));
    if (manifestDigest.empty() ||
        _stricmp(AsciiFromWide(recordedDigest).c_str(), manifestDigest.c_str()) != 0 ||
        !VerifyDigest(installer, recordedDigest) || !VerifyTrustedAuthenticode(installer)) {
        ShowFailure(L"Update verification failed."); return;
    }
    g_state.update_stage = L"record_waiting_for_shutdown";
    if (!WriteTransactionState(L"waiting_for_shutdown")) {
        ShowFailure(L"Could not record update status. Update setup was not started."); return;
    }
    g_state.update_stage = L"resolve_install_directory";
    SetStatusText(L"Closing Firewall Migration Tool…");
    bool allUsers = false;
    const std::wstring installDir = GetInstallDir(allUsers, g_state.requested_install_dir);
    if (installDir.empty()) { ShowFailure(L"Could not find the installed application. View the setup log."); return; }
    const std::wstring launcherPath = (fs::path(installDir) / L"FirewallMigrationTool.exe").wstring();
    const std::wstring backendPath = (fs::path(installDir) / L"backend" / L"fwmigrate-server.exe").wstring();
    g_state.update_stage = L"verify_application_processes";
    HANDLE launcherWaitHandle = OpenVerifiedProcess(g_state.launcher_pid, launcherPath);
    HANDLE backend = OpenVerifiedProcess(g_state.backend_pid, backendPath);
    if ((g_state.launcher_pid && !launcherWaitHandle && !ProcessHasExitedOrDoesNotExist(g_state.launcher_pid)) ||
        (g_state.backend_pid && !backend && !ProcessHasExitedOrDoesNotExist(g_state.backend_pid))) {
        if (launcherWaitHandle) CloseHandle(launcherWaitHandle);
        if (backend) CloseHandle(backend);
        ShowFailure(L"Could not verify the running application processes. Update setup was not started."); return;
    }
    if (launcherWaitHandle && WaitForSingleObject(launcherWaitHandle, 30000) == WAIT_TIMEOUT) {
        g_state.update_stage = L"terminate_verified_launcher";
        if (!TerminateProcess(launcherWaitHandle, ERROR_PROCESS_ABORTED) ||
            WaitForSingleObject(launcherWaitHandle, 5000) != WAIT_OBJECT_0) {
            CloseHandle(launcherWaitHandle);
            if (backend) CloseHandle(backend);
            ShowFailure(L"The verified app process could not be stopped. Update setup was not started."); return;
        }
    }
    if (backend && WaitForSingleObject(backend, 5000) == WAIT_TIMEOUT) {
        // The launcher Job Object normally closes and reaps its backend. This is a
        // final bounded fallback against the already path-verified backend handle.
        g_state.update_stage = L"terminate_verified_backend";
        if (!TerminateProcess(backend, ERROR_PROCESS_ABORTED) ||
            WaitForSingleObject(backend, 5000) != WAIT_OBJECT_0) {
            if (launcherWaitHandle) CloseHandle(launcherWaitHandle);
            CloseHandle(backend);
            ShowFailure(L"The verified backend process could not be stopped. Update setup was not started."); return;
        }
    }
    if ((launcherWaitHandle && WaitForSingleObject(launcherWaitHandle, 0) != WAIT_OBJECT_0) ||
        (backend && WaitForSingleObject(backend, 0) != WAIT_OBJECT_0)) {
        if (launcherWaitHandle) CloseHandle(launcherWaitHandle);
        if (backend) CloseHandle(backend);
        ShowFailure(L"The app did not close in time. Update setup was not started."); return;
    }
    if (launcherWaitHandle) CloseHandle(launcherWaitHandle);
    if (backend) CloseHandle(backend);
    g_state.update_stage = L"backup_previous_installation";
    if (!BackupInstalledVersion(installDir, allUsers)) {
        ShowFailure(L"Could not preserve the current installation. Update setup was not started."); return;
    }
    if (!WriteTransactionState(L"backed_up")) {
        ShowFailure(L"Could not record the installation backup. Update setup was not started."); return;
    }
    auto rollback = [&](const wchar_t* successMessage, const wchar_t* failureMessage, DWORD exitCode = 0) {
        g_state.update_stage = L"rollback_previous_installation";
        WriteTransactionState(L"rollback_started", exitCode);
        const bool restored = RestoreInstalledVersion(installDir, allUsers);
        g_state.failure_state = restored ? L"rolled_back" : L"rollback_failed";
        ShowFailure(restored ? successMessage : failureMessage, exitCode);
    };
    g_state.update_stage = L"record_installing_state";
    fs::path launcherExe = fs::path(installDir) / L"FirewallMigrationTool.exe";
    SetStatusText(L"Installing update…");
    if (!WriteTransactionState(L"installing")) {
        ShowFailure(L"Could not record update status. Update setup was not started."); return;
    }
    std::wstring args = (allUsers ? L"/ALLUSERS " : L"/CURRENTUSER ") + std::wstring(L"/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /NORESTARTAPPLICATIONS /FORCECLOSEAPPLICATIONS /DIR=\"") + installDir + L"\" /LOG=\"" + g_state.log_path + L"\"";
    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei); sei.fMask = SEE_MASK_NOCLOSEPROCESS; sei.lpVerb = allUsers ? L"runas" : nullptr; sei.lpFile = installer.c_str(); sei.lpParameters = args.c_str(); sei.nShow = SW_SHOWNORMAL;
    g_state.update_stage = L"start_installer";
    if (!ShellExecuteExW(&sei) || !sei.hProcess) { ShowFailure(L"Setup was cancelled or could not start. View the setup log."); return; }
    WaitForSingleObject(sei.hProcess, INFINITE);
    DWORD code = 1; GetExitCodeProcess(sei.hProcess, &code); CloseHandle(sei.hProcess);
    if (code != 0) {
        rollback(L"Update setup failed. The previous version was restored.", L"Update setup failed and the previous version could not be restored.", code); return;
    }
    g_state.update_stage = L"verify_installed_version";
    if (!WriteTransactionState(L"installed") || _wcsicmp(GetInstalledVersion(allUsers, installDir).c_str(), g_state.target_version.c_str()) != 0) {
        rollback(L"Installed version verification failed. The previous version was restored.", L"Installed version verification failed and rollback could not restore the previous version."); return;
    }
    SetStatusText(L"Opening Firewall Migration Tool…");
    g_state.update_stage = L"record_health_check_state";
    if (!WriteTransactionState(L"health_check")) {
        ShowFailure(L"Could not record update status. The app was installed but readiness is unverified."); return;
    }
    const std::wstring app = launcherExe.wstring();
    STARTUPINFOW si{}; si.cb = sizeof(si); PROCESS_INFORMATION pi{};
    g_state.ready_event = std::wstring(kRenderEventPrefix) + g_state.attempt_id;
    HANDLE renderReady = CreateEventW(nullptr, TRUE, FALSE, g_state.ready_event.c_str());
    if (!renderReady) {
        rollback(L"App readiness monitoring failed. The previous version was restored.", L"App readiness monitoring failed and rollback could not restore the previous version."); return;
    }
    std::wstring cmd = L"\"" + app + L"\" --render-ready-event \"" + g_state.ready_event + L"\"";
    std::vector<wchar_t> buf(cmd.begin(), cmd.end()); buf.push_back(0);
    g_state.update_stage = L"launch_updated_app";
    if (!CreateProcessW(launcherExe.c_str(), buf.data(), nullptr, nullptr, FALSE, 0, nullptr, installDir.c_str(), &si, &pi)) {
        CloseHandle(renderReady);
        rollback(L"The updated app could not reopen. The previous version was restored.", L"The updated app could not reopen and rollback could not restore the previous version."); return;
    }
    CloseHandle(pi.hThread);
    HANDLE waits[] = {renderReady, pi.hProcess};
    DWORD ready = WaitForMultipleObjects(2, waits, FALSE, 60000);
    CloseHandle(renderReady);
    if (ready != WAIT_OBJECT_0) {
        g_state.update_stage = L"wait_for_render_readiness";
        bool processStopped = WaitForSingleObject(pi.hProcess, 0) == WAIT_OBJECT_0;
        HANDLE verifiedLauncher = processStopped ? nullptr : OpenVerifiedProcess(pi.dwProcessId, launcherExe.wstring());
        if (verifiedLauncher) {
            processStopped = TerminateProcess(verifiedLauncher, ERROR_PROCESS_ABORTED) &&
                WaitForSingleObject(verifiedLauncher, 5000) == WAIT_OBJECT_0;
            CloseHandle(verifiedLauncher);
        }
        CloseHandle(pi.hProcess);
        if (!processStopped) {
            g_state.failure_state = L"rollback_failed";
            ShowFailure(L"The updated app did not become ready and could not be stopped safely. The previous version remains backed up."); return;
        }
        rollback(L"The updated app failed its readiness check. The previous version was restored.", L"The updated app failed its readiness check and rollback could not restore the previous version."); return;
    }
    CloseHandle(pi.hProcess);
    g_state.update_stage = L"healthy";
    if (!WriteTransactionState(L"healthy")) {
        ShowFailure(L"The app opened, but update completion could not be recorded."); return;
    }
    std::error_code cleanupError;
    const fs::path attemptDir(g_state.attempt_dir);
    const fs::path backupDir = attemptDir / L"previous_install";
    fs::remove_all(backupDir, cleanupError);
    if (cleanupError || fs::exists(backupDir)) {
        g_state.update_stage = L"cleanup_previous_install_failed";
    }
    if (!DeleteFileW((attemptDir / L"backup_complete").c_str()) && GetLastError() != ERROR_FILE_NOT_FOUND) {
        g_state.update_stage = L"cleanup_marker_failed";
    }
    if (!DeleteFileW(installer.c_str()) && GetLastError() != ERROR_FILE_NOT_FOUND) {
        g_state.update_stage = L"cleanup_installer_failed";
    }
    if (!DeleteFileW((attemptDir / L"handoff.json").c_str()) && GetLastError() != ERROR_FILE_NOT_FOUND) {
        g_state.update_stage = L"cleanup_handoff_failed";
    }
    g_state.can_close = true;
    PostMessageW(g_state.window, WM_CLOSE, 0, 0);
}

}  // namespace

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int) {
    using namespace fwmigrate::updater;

    int argc = 0; wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    g_state.attempt_id = ArgValue(argc, argv, L"--attempt-id"); g_state.ready_event = ArgValue(argc, argv, L"--ready-event");
    g_state.launcher_pid = wcstoul(ArgValue(argc, argv, L"--launcher-pid").c_str(), nullptr, 10);
    g_state.backend_pid = wcstoul(ArgValue(argc, argv, L"--backend-pid").c_str(), nullptr, 10);
    g_state.requested_install_dir = ArgValue(argc, argv, L"--install-dir");
    g_state.recovery_mode = HasArgument(argc, argv, L"--recovery");
    if (HasArgument(argc, argv, L"--maintenance-backup") || HasArgument(argc, argv, L"--maintenance-restore")) {
        const int code = RunMaintenanceMode(argc, argv, g_state.attempt_id, g_state.requested_install_dir,
            ArgValue(argc, argv, L"--attempt-dir"));
        if (argv) LocalFree(argv);
        return code;
    }
    if (argv) LocalFree(argv);
    if (!ValidAttempt(g_state.attempt_id)) return 2;
    g_state.update_mutex = CreateMutexW(nullptr, TRUE, kUpdateMutexName);
    if (!g_state.update_mutex || GetLastError() == ERROR_ALREADY_EXISTS) { if (g_state.update_mutex) CloseHandle(g_state.update_mutex); return 3; }
    wchar_t local[MAX_PATH] = {}; DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", local, MAX_PATH);
    if (!n || n >= MAX_PATH) return 2;
    g_state.attempt_dir = (fs::path(local) / kAppDataFolder / L"updates" / g_state.attempt_id).wstring();
    const std::string record = ReadText(fs::path(g_state.attempt_dir) / L"handoff.json");
    const std::string transaction = ReadText(fs::path(g_state.attempt_dir) / L"transaction.json");
    g_state.rollback_recovery_mode = g_state.recovery_mode && JsonString(transaction, "state") == L"rollback_started";
    const std::wstring recordedId = JsonString(record, "attempt_id");
    g_state.setup_path = JsonString(record, "installer_basename");
    g_state.target_version = JsonString(record, "target_version");
    if (recordedId != g_state.attempt_id || record.find("\"schema_version\":1") == std::string::npos || g_state.setup_path.empty() ||
        g_state.target_version.empty() || !std::all_of(g_state.target_version.begin(), g_state.target_version.end(), [](wchar_t ch) {
            return (ch >= L'0' && ch <= L'9') || (ch >= L'a' && ch <= L'z') ||
                (ch >= L'A' && ch <= L'Z') || ch == L'.' || ch == L'+' || ch == L'-';
        }) || fs::path(g_state.setup_path).filename() != g_state.setup_path) return 2;
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    INITCOMMONCONTROLSEX controls{sizeof(INITCOMMONCONTROLSEX), ICC_STANDARD_CLASSES}; InitCommonControlsEx(&controls);
    WNDCLASSEXW wc{}; wc.cbSize = sizeof(wc); wc.lpfnWndProc = WndProc; wc.hInstance = instance;
    wc.lpszClassName = kUpdaterWindowClass;
    wc.hIcon = LoadIconW(instance, MAKEINTRESOURCEW(1));
    wc.hIconSm = wc.hIcon;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    RegisterClassExW(&wc);
    UINT sysDpi = GetDpiForSystem();
    if (!sysDpi) sysDpi = 96;
    RECT initialWin{};
    ComputeRelativeWindowRect(nullptr, sysDpi, 0, initialWin, true);
    g_state.window = CreateWindowExW(
        WS_EX_TOPMOST, wc.lpszClassName, L"Firewall Tool Update",
        WS_CAPTION | WS_SYSMENU,
        initialWin.left, initialWin.top,
        initialWin.right - initialWin.left, initialWin.bottom - initialWin.top,
        nullptr, nullptr, instance, nullptr);
    if (!g_state.window) return 2;
    ShowWindow(g_state.window, SW_SHOWNORMAL); UpdateWindow(g_state.window);
    if (g_state.recovery_mode) {
        HANDLE ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, g_state.ready_event.c_str());
        if (!ready) ShowFailure(L"Native updater recovery could not acknowledge startup.");
        else {
            if (!g_state.rollback_recovery_mode && !WriteTransactionState(L"recovery_started")) ShowFailure(L"Could not record update recovery status.");
            else {
                SetEvent(ready);
                std::thread(g_state.rollback_recovery_mode ? RunRollbackRecovery : RunUpdate).detach();
            }
            CloseHandle(ready);
        }
    } else {
        HANDLE ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, g_state.ready_event.c_str());
        if (!ready) ShowFailure(L"Native updater could not acknowledge startup.");
        else {
            if (!WriteTransactionState(L"started")) { ShowFailure(L"Could not record update status."); }
            else { SetEvent(ready); std::thread(RunUpdate).detach(); }
            CloseHandle(ready);
        }
    }
    MSG msg{}; while (GetMessageW(&msg, nullptr, 0, 0) > 0) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    if (g_state.update_mutex) { ReleaseMutex(g_state.update_mutex); CloseHandle(g_state.update_mutex); }
    return 0;
}
