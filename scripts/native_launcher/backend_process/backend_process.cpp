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
#include <map>
#include <utility>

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

namespace {
struct Handle {
    HANDLE value = nullptr;
    Handle() = default;
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    ~Handle() { close(); }
    HANDLE release() { return std::exchange(value, nullptr); }
    void close() {
        if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value);
        value = nullptr;
    }
};

struct Attributes {
    std::vector<unsigned char> storage;
    LPPROC_THREAD_ATTRIBUTE_LIST list = nullptr;
    ~Attributes() { if (list) DeleteProcThreadAttributeList(list); }
    bool init(HANDLE (&handles)[3]) {
        SIZE_T bytes = 0;
        InitializeProcThreadAttributeList(nullptr, 1, 0, &bytes);
        if (!bytes) return false;
        storage.resize(bytes);
        auto* ptr = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
        if (!InitializeProcThreadAttributeList(ptr, 1, 0, &bytes)) return false;
        list = ptr;
        return UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            handles, sizeof(handles), nullptr, nullptr) != FALSE;
    }
};

struct Environment {
    std::vector<wchar_t> block;
    ~Environment() { SecureZeroMemory(block.data(), block.size() * sizeof(wchar_t)); }
    bool build(const AppState& app, bool browser, bool updater, const fs::path& dist) {
        auto less = [](const std::wstring& a, const std::wstring& b) {
            return CompareStringOrdinal(a.c_str(), -1, b.c_str(), -1, TRUE) == CSTR_LESS_THAN;
        };
        std::map<std::wstring, std::wstring, decltype(less)> vars(less);
        std::unique_ptr<wchar_t, decltype(&FreeEnvironmentStringsW)> env(
            GetEnvironmentStringsW(), FreeEnvironmentStringsW);
        if (!env) return false;
        for (auto* p = env.get(); *p; p += wcslen(p) + 1) {
            std::wstring entry(p);
            auto pos = entry.find(L'=', 1); // Preserve drive entries such as =C:.
            if (pos != std::wstring::npos) vars[entry.substr(0, pos)] = entry.substr(pos + 1);
        }
        vars[L"FWMIGRATE_WEB_MODE"] = L"local";
        vars[L"FWMIGRATE_DESKTOP_ACTIVITY"] = browser ? L"0" : L"1";
        vars.erase(L"FWMIGRATE_NATIVE_UPDATE_STAGING");
        if (updater) vars[L"FWMIGRATE_NATIVE_UPDATE_STAGING"] = L"1";
        if (fs::is_directory(dist)) vars[L"FWMIGRATE_FRONTEND_DIST_DIR"] = dist.wstring();
        auto& token = vars[L"FWMIGRATE_DESKTOP_TOKEN"];
        token.assign(app.desktop_token.begin(), app.desktop_token.end());
        size_t size = 1;
        for (const auto& [key, value] : vars) size += key.size() + value.size() + 2;
        block.reserve(size);
        for (const auto& [key, value] : vars) {
            block.insert(block.end(), key.begin(), key.end());
            block.push_back(L'=');
            block.insert(block.end(), value.begin(), value.end());
            block.push_back(0);
        }
        block.push_back(0);
        SecureZeroMemory(token.data(), token.size() * sizeof(wchar_t));
        return true;
    }
};

struct ReadyReader {
    std::string line;
    bool overflow = false;
    template<class Callback>
    void feed(const char* data, DWORD count, Callback consume) {
        for (DWORD i = 0; i < count; ++i) {
            if (data[i] == '\n') {
                if (!overflow) consume(TrimAscii(line));
                line.clear();
                overflow = false;
            } else if (line.size() < 4096) {
                line.push_back(data[i]);
            } else {
                overflow = true;
            }
        }
    }
};

template<class T>
void ApplyPolicy(HANDLE process, PROCESS_INFORMATION_CLASS kind, T value, bool desired,
                 bool& applied, bool& supported, const char* event) {
    if (desired == applied || (desired && !supported)) return;
    const auto kernel = GetModuleHandleW(L"kernel32.dll");
    static const auto get = reinterpret_cast<decltype(&GetProcessInformation)>(
        GetProcAddress(kernel, "GetProcessInformation"));
    static const auto set = reinterpret_cast<decltype(&SetProcessInformation)>(
        GetProcAddress(kernel, "SetProcessInformation"));
    T current = value;
    if (!get || !set || (desired && !get(process, kind, &current, sizeof(current))) ||
        !set(process, kind, &value, sizeof(value))) {
        // Disable failed opt-ins. Keep retrying restores.
        if (supported) RecordDiagnosticEvent("backend_policy_unavailable", GetLastError());
        supported = false;
        return;
    }
    applied = desired;
    RecordDiagnosticEvent(event);
}
}  // namespace

void RefreshBackendPolicy(AppState& app, bool forceNormal) {
    if (!app.backend_process) return;
    const bool idle = !forceNormal && app.backend_tray && app.backend_idle && app.backend_ready &&
        app.capabilities_ready && !app.shutdown_started && !app.backend_recovery_pending &&
        !app.update_handoff_pending && !IsWindowVisible(app.hwnd) &&
        (!app.task_manager || app.task_manager->ActiveTasks().empty());
    if (!idle) app.backend_idle_since = 0;
    const auto now = GetTickCount64();
    if (idle && !app.backend_idle_since) app.backend_idle_since = now;
    const bool low = idle && now - app.backend_idle_since >= 300'000;
    constexpr ULONG speed = PROCESS_POWER_THROTTLING_EXECUTION_SPEED;
    PROCESS_POWER_THROTTLING_STATE power{PROCESS_POWER_THROTTLING_CURRENT_VERSION, speed, idle ? speed : 0UL};
    ApplyPolicy(app.backend_process, ProcessPowerThrottling, power, idle,
        app.backend_eco, app.backend_power_supported, idle ? "backend_eco" : "backend_normal");
    MEMORY_PRIORITY_INFORMATION memory{static_cast<ULONG>(low ? MEMORY_PRIORITY_BELOW_NORMAL : MEMORY_PRIORITY_NORMAL)};
    ApplyPolicy(app.backend_process, ProcessMemoryPriority, memory, low,
        app.backend_low_memory, app.backend_memory_supported, low ? "backend_memory_low" : "backend_memory_normal");
}

bool SpawnBackendProcess(AppState& app, bool browserMode) {
    const uint64_t generation = ++app.backend_generation;
    app.backend_ready = false;
    app.backend_health_failures = 0;
    app.backend_url.clear();
    app.backend_port = 0;
    app.desktop_token = GenerateDesktopToken();
    if (app.desktop_token.empty()) return false;

    Handle job;
    job.value = CreateJobObjectW(nullptr, nullptr);
    if (!job.value) return false;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jobInfo{};
    // The updater closes this job when it shuts down the launcher; the backend tree is reaped with it.
    jobInfo.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_BREAKAWAY_OK;
    if (!SetInformationJobObject(job.value, JobObjectExtendedLimitInformation, &jobInfo, sizeof(jobInfo))) {
        return false;
    }

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    Handle stdoutRead, stdoutWrite, stdinRead, stdinWrite;
    if (!CreatePipe(&stdoutRead.value, &stdoutWrite.value, &sa, 0) ||
        !CreatePipe(&stdinRead.value, &stdinWrite.value, &sa, 0) ||
        !SetHandleInformation(stdoutRead.value, HANDLE_FLAG_INHERIT, 0) ||
        !SetHandleInformation(stdinWrite.value, HANDLE_FLAG_INHERIT, 0)) return false;

    fs::path exeDir = GetExeDir();
    fs::path serverExe = exeDir / L"backend" / L"fwmigrate-server.exe";
    fs::path frontendDist = exeDir / L"frontend_dist";
    const bool nativeUpdaterAvailable = !browserMode && fs::is_regular_file(exeDir / L"FirewallMigrationToolUpdater.exe");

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
    Handle log;
    log.value = CreateFileW(
        logPath.c_str(),
        FILE_APPEND_DATA,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        &sa,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);

    if (log.value == INVALID_HANDLE_VALUE) {
        log.value = CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
            &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (log.value == INVALID_HANDLE_VALUE) return false;
    }
    HANDLE handles[]{stdinRead.value, stdoutWrite.value, log.value};
    Attributes attributes;
    if (!attributes.init(handles)) return false;
    STARTUPINFOEXW si{};
    si.StartupInfo.cb = sizeof(si);
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = stdinRead.value;
    si.StartupInfo.hStdOutput = stdoutWrite.value;
    si.StartupInfo.hStdError = log.value;
    si.lpAttributeList = attributes.list;
    PROCESS_INFORMATION pi{};
    {
        Environment env;
        if (!env.build(app, browserMode, nativeUpdaterAvailable, frontendDist)) return false;
        auto create = [&](DWORD extra) {
            auto command = cmdLine;
            return CreateProcessW(nullptr, command.data(), nullptr, nullptr, TRUE,
                CREATE_NO_WINDOW | CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT |
                CREATE_UNICODE_ENVIRONMENT | extra, env.block.data(), exeDir.c_str(), &si.StartupInfo, &pi);
        };
        if (!create(CREATE_BREAKAWAY_FROM_JOB) && !create(0)) return false;
    }
    Handle process, thread;
    process.value = pi.hProcess;
    thread.value = pi.hThread;
    stdoutWrite.close();
    stdinRead.close();
    log.close();
    if (!AssignProcessToJobObject(job.value, process.value) || ResumeThread(thread.value) == DWORD(-1)) {
        TerminateProcess(process.value, ERROR_PROCESS_ABORTED);
        WaitForSingleObject(process.value, 5000);
        return false;
    }
    thread.close();
    app.job_object = job.release();
    app.backend_process = process.release();
    app.backend_stdin_write = stdinWrite.release();
    app.backend_stdout_read = stdoutRead.release();
    app.backend_idle = app.backend_eco = app.backend_low_memory = false;
    app.backend_memory_supported = app.backend_power_supported = true;
    app.backend_idle_since = 0;

    if (browserMode) {
        ReadyReader reader;
        char chunk[512];
        DWORD bytes = 0;
        while (!app.backend_ready && ReadFile(app.backend_stdout_read, chunk, sizeof(chunk), &bytes, nullptr) && bytes) {
            reader.feed(chunk, bytes, [&](const std::string& line) {
                if (!app.backend_ready) app.backend_ready = ParseReadyUrl(line, app.backend_url, app.backend_port);
            });
        }
        if (!app.backend_ready) ShutdownBackend(app);
        return app.backend_ready;
    }

    try {
        app.stdout_thread = std::thread([&app, generation]() {
            ReadyReader reader;
            char chunk[512];
            DWORD readBytes = 0;
            bool signaled = false;
            while (ReadFile(app.backend_stdout_read, chunk, sizeof(chunk), &readBytes, nullptr) && readBytes > 0) {
                reader.feed(chunk, readBytes, [&](const std::string& line) {
                    if (signaled) {
                        if (line == "DESKTOP IDLE" || line == "DESKTOP BUSY") {
                            PostMessageW(app.hwnd, WM_APP_BACKEND_ACTIVITY, static_cast<WPARAM>(generation),
                                line == "DESKTOP IDLE");
                        }
                        return;
                    }
                    std::string url;
                    uint16_t port = 0;
                    if (ParseReadyUrl(line, url, port)) {
                        signaled = true;
                        auto* payload = new BackendReadyPayload{generation, std::move(url), port};
                        if (!PostMessageW(app.hwnd, WM_APP_BACKEND_READY, 0, reinterpret_cast<LPARAM>(payload))) {
                            delete payload;
                        }
                    }
                });
            }
            if (!signaled && app.hwnd) {
                PostMessageW(app.hwnd, WM_APP_BACKEND_FAILED, static_cast<WPARAM>(generation), 0);
            } else if (signaled && app.hwnd) {
                PostMessageW(app.hwnd, WM_APP_BACKEND_EXITED, static_cast<WPARAM>(generation), 0);
            }
        });
    } catch (...) {
        ShutdownBackend(app);
        return false;
    }
    if (app.hwnd && SetTimer(app.hwnd, kBackendReadinessTimerId, 30'000, nullptr) == 0) {
        ShutdownBackend(app);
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
    if (app.stdout_thread.joinable()) app.stdout_thread.join();
    if (app.backend_stdout_read) {
        CloseHandle(app.backend_stdout_read);
        app.backend_stdout_read = nullptr;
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
