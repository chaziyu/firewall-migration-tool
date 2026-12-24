#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "coordinator.h"

#include "download.h"
#include "release_client.h"
#include "../utilities/encoding.h"
#include "../utilities/json.h"
#include "../utilities/paths.h"

#include <windows.h>

#include <algorithm>
#include <filesystem>
#include <vector>

namespace fwmigrate::launcher {

void PostUpdateProgress(AppState& app, const std::string& state, uint64_t received, uint64_t total,
                        const std::string& message) {
    if (app.task_manager) app.task_manager->ReportConflict("native-update", received, total, message, state);
}

bool StartNativeUpdateWork(AppState& app, int64_t callId, bool download) {
    if (app.update_busy.exchange(true)) return false;
    app.update_cancelled.store(false);
    std::string taskId;
    const bool queued = app.task_manager && app.task_manager->Submit(
        "update",
        "native-update",
        callId,
        true,
        [&app, download](const NativeTaskContext&) {
            NativeTaskManager::WorkResult result;
            if (download) {
                std::string error;
                result.ok = DownloadNativeUpdate(app, result.payload, error);
                if (!result.ok) {
                    result.payload = JsonValue::MakeString(error);
                    {
                        std::lock_guard<std::mutex> guard(app.update_mutex);
                        app.update_attempt_id.clear();
                    }
                    PostUpdateProgress(app, "failed", 0, 0, error);
                }
            } else {
                result.payload = JsonValue::MakeObject();
                std::string error;
                if (!CheckNativeRelease(app, result.payload, error)) {
                    result.payload.obj_val["mode"] = JsonValue::MakeString("desktop");
                    result.payload.obj_val["checked"] = JsonValue::MakeBool(false);
                    result.payload.obj_val["update_available"] = JsonValue::MakeBool(false);
                    result.payload.obj_val["can_auto_install"] = JsonValue::MakeBool(false);
                    result.payload.obj_val["error"] = JsonValue::MakeString(error);
                }
                result.ok = true;
            }
            return result;
        }, taskId);
    if (!queued) {
        app.update_busy.store(false);
        return false;
    }
    app.update_task_id = taskId;
    return true;
}

bool LaunchPendingUpdateRecovery() {
    const fs::path updates = GetAppDataDir() / L"updates";
    std::error_code ec;
    if (!fs::is_directory(updates, ec)) return false;
    for (const auto& entry : fs::directory_iterator(updates, ec)) {
        if (ec || entry.is_symlink(ec) || !entry.is_directory(ec)) continue;
        const std::wstring attemptId = entry.path().filename().wstring();
        if (attemptId.size() != 32 || !std::all_of(attemptId.begin(), attemptId.end(), [](wchar_t c) {
            return (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f');
        })) continue;
        const fs::path statePath = entry.path() / L"transaction.json";
        const fs::path handoffPath = entry.path() / L"handoff.json";
        if (fs::is_symlink(statePath, ec) || fs::is_symlink(handoffPath, ec)) { ec.clear(); continue; }
        uintmax_t stateSize = fs::file_size(statePath, ec);
        if (ec || stateSize > 64 * 1024) { ec.clear(); continue; }
        uintmax_t handoffSize = fs::file_size(handoffPath, ec);
        if (ec || handoffSize > 64 * 1024) { ec.clear(); continue; }
        std::string stateText, handoffText;
        if (!ReadTextFileUtf8(statePath, stateText) || !ReadTextFileUtf8(handoffPath, handoffText)) continue;
        JsonValue state, handoff;
        if (!JsonParser(stateText).Parse(state) || !JsonParser(handoffText).Parse(handoff) ||
            state.GetInt("schema_version", 0) != 1 || handoff.GetInt("schema_version", 0) != 1 ||
            state.GetString("attempt_id") != WideToUtf8(attemptId) || handoff.GetString("attempt_id") != WideToUtf8(attemptId)) continue;
        const std::string status = state.GetString("state");
        if (status != "started" && status != "waiting_for_shutdown" && status != "installing" &&
            status != "backed_up" && status != "installed" && status != "health_check" &&
            status != "recovery_started" && status != "rollback_started") continue;
        const std::string installerName = handoff.GetString("installer_basename");
        if (installerName.empty() || fs::path(Utf8ToWide(installerName)).filename() != Utf8ToWide(installerName)) continue;

        const fs::path helper = entry.path() / L"FirewallMigrationToolUpdater.exe";
        if (!CopyFileW((GetExeDir() / L"FirewallMigrationToolUpdater.exe").c_str(), helper.c_str(), FALSE) &&
            GetLastError() != ERROR_FILE_EXISTS) continue;
        const std::wstring eventName = std::wstring(kUpdaterRecoveryEventPrefix) + attemptId;
        HANDLE event = CreateEventW(nullptr, TRUE, FALSE, eventName.c_str());
        if (!event) continue;
        std::wstring cmd = L"\"" + helper.wstring() + L"\" --attempt-id " + attemptId +
            L" --ready-event \"" + eventName + L"\" --launcher-pid 0 --backend-pid 0 --install-dir \"" +
            GetExeDir().wstring() + L"\" --recovery";
        std::vector<wchar_t> cmdBuffer(cmd.begin(), cmd.end());
        cmdBuffer.push_back(L'\0');
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION process{};
        const BOOL created = CreateProcessW(helper.c_str(), cmdBuffer.data(), nullptr, nullptr, FALSE,
            CREATE_NEW_PROCESS_GROUP, nullptr, entry.path().c_str(), &startup, &process);
        if (!created) { CloseHandle(event); continue; }
        CloseHandle(process.hThread);
        const DWORD ready = WaitForSingleObject(event, 10000);
        CloseHandle(event);
        if (ready == WAIT_OBJECT_0) {
            CloseHandle(process.hProcess);
            return true;
        }
        if (WaitForSingleObject(process.hProcess, 0) != WAIT_OBJECT_0) {
            TerminateProcess(process.hProcess, ERROR_PROCESS_ABORTED);
            WaitForSingleObject(process.hProcess, 5000);
        }
        CloseHandle(process.hProcess);
        return false;
    }
    return false;
}

}  // namespace fwmigrate::launcher
