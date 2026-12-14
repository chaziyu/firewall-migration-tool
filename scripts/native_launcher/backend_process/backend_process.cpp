#include "backend_process.h"

#include "../diagnostics/trace.h"
#include "../http/winhttp_client.h"
#include "../utilities/encoding.h"
#include "../utilities/paths.h"
#include "../window/window_manager.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <vector>

namespace fwmigrate::launcher {

bool ParseReadyUrl(const std::string& line, std::string& outUrl, uint16_t& outPort) {
    static constexpr char kPrefix[] = "READY ";
    if (line.compare(0, sizeof(kPrefix) - 1, kPrefix) != 0) return false;
    std::string url = TrimAscii(line.substr(sizeof(kPrefix) - 1));
    const std::string httpPrefix = "http://127.0.0.1:";
    if (url.compare(0, httpPrefix.size(), httpPrefix) != 0) return false;
    size_t slashPos = url.find('/', httpPrefix.size());
    std::string portStr = (slashPos == std::string::npos)
        ? url.substr(httpPrefix.size())
        : url.substr(httpPrefix.size(), slashPos - httpPrefix.size());
    if (portStr.empty()) return false;
    for (char c : portStr) {
        if (!std::isdigit(static_cast<unsigned char>(c))) return false;
    }
    unsigned long portNum = std::strtoul(portStr.c_str(), nullptr, 10);
    if (portNum == 0 || portNum > 65535) return false;
    outUrl = url;
    outPort = static_cast<uint16_t>(portNum);
    return true;
}

bool SpawnBackendProcess(AppState& app, bool browserMode) {
    const uint64_t generation = ++app.backend_generation;
    app.backend_ready = false;
    app.backend_health_failures = 0;
    app.backend_url.clear();
    app.backend_port = 0;
    app.desktop_token = GenerateDesktopToken();
    if (app.desktop_token.empty()) return false;

    app.job_object = CreateJobObjectW(nullptr, nullptr);
    if (!app.job_object) return false;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jobInfo{};
    // The updater closes this job when it shuts down the launcher; the backend tree is reaped with it.
    jobInfo.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_BREAKAWAY_OK;
    if (!SetInformationJobObject(app.job_object, JobObjectExtendedLimitInformation, &jobInfo, sizeof(jobInfo))) {
        CloseHandle(app.job_object);
        app.job_object = nullptr;
        return false;
    }

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE stdoutRead = nullptr;
    HANDLE stdoutWrite = nullptr;
    HANDLE stdinRead = nullptr;
    HANDLE stdinWrite = nullptr;
    if (!CreatePipe(&stdoutRead, &stdoutWrite, &sa, 0) || !CreatePipe(&stdinRead, &stdinWrite, &sa, 0)) {
        if (stdoutRead) CloseHandle(stdoutRead);
        if (stdoutWrite) CloseHandle(stdoutWrite);
        if (stdinRead) CloseHandle(stdinRead);
        if (stdinWrite) CloseHandle(stdinWrite);
        return false;
    }
    SetHandleInformation(stdoutRead, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(stdinWrite, HANDLE_FLAG_INHERIT, 0);

    fs::path exeDir = GetExeDir();
    fs::path serverExe = exeDir / L"backend" / L"fwmigrate-server.exe";
    fs::path frontendDist = exeDir / L"frontend_dist";
    const bool nativeUpdaterAvailable = !browserMode && fs::is_regular_file(exeDir / L"FirewallMigrationToolUpdater.exe");

    SetEnvironmentVariableW(L"FWMIGRATE_WEB_MODE", L"local");
    SetEnvironmentVariableW(L"FWMIGRATE_DESKTOP_TOKEN", Utf8ToWide(app.desktop_token).c_str());
    SetEnvironmentVariableW(L"FWMIGRATE_NATIVE_UPDATE_STAGING", nativeUpdaterAvailable ? L"1" : nullptr);
    if (fs::is_directory(frontendDist)) {
        SetEnvironmentVariableW(L"FWMIGRATE_FRONTEND_DIST_DIR", frontendDist.c_str());
    }

    std::wstring cmdLine = L"\"" + serverExe.wstring() + L"\" --ready-stdout";
    if (!fs::is_regular_file(serverExe)) {
        // Developer fallback if launched directly from source tree.
        fs::path repoRoot = exeDir;
        if (!fs::is_regular_file(repoRoot / L"scripts" / L"desktop_server.py")) {
            repoRoot = exeDir.parent_path().parent_path();
        }
        fs::path venvPy = repoRoot / L".venv" / L"Scripts" / L"python.exe";
        fs::path serverPy = repoRoot / L"scripts" / L"desktop_server.py";
        if (fs::is_regular_file(venvPy) && fs::is_regular_file(serverPy)) {
            cmdLine = L"\"" + venvPy.wstring() + L"\" \"" + serverPy.wstring() + L"\" --ready-stdout";
        }
    }
    if (browserMode) cmdLine += L" --browser-mode";

    fs::path logPath = GetLauncherLogPath();
    HANDLE stderrLogHandle = CreateFileW(
        logPath.c_str(),
        FILE_APPEND_DATA,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        &sa,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = stdinRead;
    si.hStdOutput = stdoutWrite;
    si.hStdError = (stderrLogHandle != INVALID_HANDLE_VALUE) ? stderrLogHandle : GetStdHandle(STD_ERROR_HANDLE);

    PROCESS_INFORMATION pi{};
    DWORD flags = CREATE_NO_WINDOW;
    if (app.job_object) flags |= CREATE_BREAKAWAY_FROM_JOB;

    std::vector<wchar_t> cmdBuf(cmdLine.begin(), cmdLine.end());
    cmdBuf.push_back(L'\0');

    BOOL created = CreateProcessW(
        nullptr,
        cmdBuf.data(),
        nullptr,
        nullptr,
        TRUE,
        flags,
        nullptr,
        exeDir.c_str(),
        &si,
        &pi);
    if (!created && (flags & CREATE_BREAKAWAY_FROM_JOB)) {
        flags &= ~CREATE_BREAKAWAY_FROM_JOB;
        created = CreateProcessW(
            nullptr,
            cmdBuf.data(),
            nullptr,
            nullptr,
            TRUE,
            flags,
            nullptr,
            exeDir.c_str(),
            &si,
            &pi);
    }

    SetEnvironmentVariableW(L"FWMIGRATE_DESKTOP_TOKEN", nullptr);
    SetEnvironmentVariableW(L"FWMIGRATE_NATIVE_UPDATE_STAGING", nullptr);
    CloseHandle(stdoutWrite);
    CloseHandle(stdinRead);
    if (stderrLogHandle != INVALID_HANDLE_VALUE) {
        CloseHandle(stderrLogHandle);
    }

    if (!created) {
        CloseHandle(stdoutRead);
        CloseHandle(stdinWrite);
        return false;
    }

    if (!app.job_object || !AssignProcessToJobObject(app.job_object, pi.hProcess)) {
        TerminateProcess(pi.hProcess, ERROR_PROCESS_ABORTED);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hProcess);
        CloseHandle(stdoutRead);
        CloseHandle(stdinWrite);
        return false;
    }
    CloseHandle(pi.hThread);

    app.backend_process = pi.hProcess;
    app.backend_stdin_write = stdinWrite;
    app.backend_stdout_read = stdoutRead;

    if (browserMode) {
        std::string buffer;
        char chunk[512];
        DWORD readBytes = 0;
        while (ReadFile(stdoutRead, chunk, sizeof(chunk), &readBytes, nullptr) && readBytes > 0) {
            buffer.append(chunk, readBytes);
            size_t nl = buffer.find('\n');
            if (nl != std::string::npos) {
                std::string line = TrimAscii(buffer.substr(0, nl));
                if (ParseReadyUrl(line, app.backend_url, app.backend_port)) {
                    app.backend_ready = true;
                    break;
                }
                buffer.erase(0, nl + 1);
            }
        }
        return app.backend_ready;
    }

    app.stdout_thread = std::thread([&app, generation]() {
        std::string buffer;
        char chunk[512];
        DWORD readBytes = 0;
        bool signaled = false;
        while (ReadFile(app.backend_stdout_read, chunk, sizeof(chunk), &readBytes, nullptr) && readBytes > 0) {
            if (!signaled) {
                buffer.append(chunk, readBytes);
                size_t nl = 0;
                while ((nl = buffer.find('\n')) != std::string::npos) {
                    std::string line = TrimAscii(buffer.substr(0, nl));
                    buffer.erase(0, nl + 1);
                    std::string url;
                    uint16_t port = 0;
                    if (ParseReadyUrl(line, url, port)) {
                        signaled = true;
                        auto* payload = new BackendReadyPayload{generation, std::move(url), port};
                        if (!PostMessageW(app.hwnd, WM_APP_BACKEND_READY, 0, reinterpret_cast<LPARAM>(payload))) {
                            delete payload;
                        }
                        break;
                    }
                }
            }
        }
        if (!signaled && app.hwnd) {
            PostMessageW(app.hwnd, WM_APP_BACKEND_FAILED, static_cast<WPARAM>(generation), 0);
        } else if (signaled && app.hwnd) {
            PostMessageW(app.hwnd, WM_APP_BACKEND_EXITED, static_cast<WPARAM>(generation), 0);
        }
    });
    if (app.hwnd && SetTimer(app.hwnd, kBackendReadinessTimerId, 30'000, nullptr) == 0) {
        return false;
    }
    return true;
}

void ShutdownBackend(AppState& app) {
    if (app.backend_stdin_write) {
        CloseHandle(app.backend_stdin_write);
        app.backend_stdin_write = nullptr;
    }
    if (app.backend_process) {
        WaitForSingleObject(app.backend_process, 2000);
        CloseHandle(app.backend_process);
        app.backend_process = nullptr;
    }
    if (app.job_object) {
        CloseHandle(app.job_object);
        app.job_object = nullptr;
    }
    if (app.backend_stdout_read) {
        CloseHandle(app.backend_stdout_read);
        app.backend_stdout_read = nullptr;
    }
    if (app.stdout_thread.joinable()) {
        app.stdout_thread.join();
    }
    if (app.backend_health_probe_thread.joinable()) app.backend_health_probe_thread.join();
}

void StartBackendHealthProbe(AppState& app) {
    if (app.backend_health_result_pending.load()) return;
    bool expected = false;
    if (!app.backend_health_probe_running.compare_exchange_strong(expected, true)) return;
    if (app.backend_health_probe_thread.joinable()) app.backend_health_probe_thread.join();
    const HWND hwnd = app.hwnd;
    const uint64_t generation = app.backend_generation;
    const uint16_t port = app.backend_port;
    const std::string desktopToken = app.desktop_token;
    try {
        app.backend_health_probe_thread = std::thread([&app, hwnd, generation, port, desktopToken]() {
            const bool healthy = ProbeAuthenticatedBackend(port, desktopToken);
            app.backend_health_probe_running.store(false);
            app.backend_health_result_pending.store(true);
            auto* payload = new BackendHealthPayload{generation, healthy};
            if (!PostMessageW(hwnd, WM_APP_BACKEND_HEALTH_RESULT, static_cast<WPARAM>(generation), reinterpret_cast<LPARAM>(payload))) {
                app.backend_health_result_pending.store(false);
                delete payload;
            }
        });
    } catch (...) {
        app.backend_health_probe_running.store(false);
        RecordStartupEvent("backend_health_probe_start_failed");
        if (++app.backend_health_failures >= 3) {
            ScheduleBackendRecovery(app, app.backend_generation);
        }
    }
}

void FailBackendRecovery(AppState& app) {
    if (app.shutdown_started || app.force_quit) return;
    app.backend_recovery_pending = false;
    KillTimer(app.hwnd, kBackendRecoveryTimerId);
    app.force_quit = true;
    ShowAndFocusMainWindow(app);
    MessageBoxW(
        app.hwnd,
        L"The local backend could not be recovered after two automatic restart attempts. Restart the application to continue. Any unfinished operation was interrupted.",
        kWindowTitle,
        MB_OK | MB_ICONERROR);
    PostMessageW(app.hwnd, WM_CLOSE, 0, 0);
}

void ScheduleBackendRecovery(AppState& app, uint64_t generation) {
    if (app.shutdown_started || app.force_quit || app.update_handoff_pending ||
        generation != app.backend_generation || app.hwnd == nullptr) {
        return;
    }
    if (!app.backend_recovery_pending) {
        app.backend_recovery_pending = true;
        KillTimer(app.hwnd, kBackendReadinessTimerId);
        KillTimer(app.hwnd, kBackendHealthPollTimerId);
        app.backend_ready = false;
        app.shell_interactive = false;
        app.capabilities_ready = false;
        app.navigated = false;
        if (app.webview) app.webview->Stop();
        ShowAndFocusMainWindow(app);
        SetWindowTextW(app.hwnd, L"Restarting local backend — Firewall Migration Tool");
        app.backend_recovery_notice = true;
    }

    const ULONGLONG now = GetTickCount64();
    app.backend_restart_times_ms.erase(
        std::remove_if(
            app.backend_restart_times_ms.begin(),
            app.backend_restart_times_ms.end(),
            [now](ULONGLONG started) { return now - started >= 60'000; }),
        app.backend_restart_times_ms.end());
    if (app.backend_restart_times_ms.size() >= 2) {
        FailBackendRecovery(app);
        return;
    }

    const UINT delayMs = app.backend_restart_times_ms.empty() ? 1000 : 3000;
    KillTimer(app.hwnd, kBackendRecoveryTimerId);
    if (SetTimer(app.hwnd, kBackendRecoveryTimerId, delayMs, nullptr) == 0) {
        FailBackendRecovery(app);
    }
}

void AttemptBackendRecovery(AppState& app) {
    KillTimer(app.hwnd, kBackendRecoveryTimerId);
    if (!app.backend_recovery_pending || app.shutdown_started || app.force_quit || app.update_handoff_pending) {
        return;
    }
    if (app.backend_health_probe_running.load()) {
        SetTimer(app.hwnd, kBackendRecoveryTimerId, 250, nullptr);
        return;
    }
    if (app.backend_health_probe_thread.joinable()) app.backend_health_probe_thread.join();
    const ULONGLONG now = GetTickCount64();
    app.backend_restart_times_ms.erase(
        std::remove_if(
            app.backend_restart_times_ms.begin(),
            app.backend_restart_times_ms.end(),
            [now](ULONGLONG started) { return now - started >= 60'000; }),
        app.backend_restart_times_ms.end());
    if (app.backend_restart_times_ms.size() >= 2) {
        FailBackendRecovery(app);
        return;
    }
    app.backend_restart_times_ms.push_back(now);
    RecordStartupEvent("backend_recovery_attempt");
    ShutdownBackend(app);
    if (!SpawnBackendProcess(app, false)) {
        ScheduleBackendRecovery(app, app.backend_generation);
        return;
    }
    RecordStartupEvent("backend_recovery_spawned");
}

}  // namespace fwmigrate::launcher
