#include "js_bridge.h"

#include "../diagnostics/trace.h"
#include "../file_transfer/file_transfer.h"
#include "../http/winhttp_client.h"
#include "../updater/coordinator.h"
#include "../utilities/encoding.h"
#include "../utilities/paths.h"
#include "../utilities/preferences.h"
#include "../webview/webview_host.h"
#include "../window/window_manager.h"

#include <algorithm>
#include <cctype>
#include <thread>
#include <utility>
#include <vector>

namespace fwmigrate::launcher {

void ResolveJsBridgeCall(AppState& app, int64_t callId, bool ok, const JsonValue& resultPayload) {
    if (!app.webview) return;
    std::string script = "window.__fwNativeResolve && window.__fwNativeResolve(" +
        std::to_string(callId) + "," + (ok ? "true" : "false") + "," +
        JsonSerialize(resultPayload) + ");";
    std::wstring wscript = Utf8ToWide(script);
    app.webview->ExecuteScript(wscript.c_str(), nullptr);
}

static void RegisterArchive(AppState& app, int64_t callId, const fs::path& path, const JsonValue& params) {
    if (path.empty()) {
        // Virtual files have no local backing path. Keep the binary upload available.
        ResolveJsBridgeCall(app, callId, true, JsonValue::MakeString(""));
        return;
    }
    const auto purpose = params.GetString("purpose");
    const auto name = path.filename().wstring();
    const bool fmc = purpose == "fmc" && EndsWithCaseInsensitive(name, L".tar");
    const bool supportedArchive = (purpose == "checkpoint" || purpose == "tsf") && (EndsWithCaseInsensitive(name, L".zip") ||
        EndsWithCaseInsensitive(name, L".tgz") || EndsWithCaseInsensitive(name, L".tar.gz"));
    WIN32_FILE_ATTRIBUTE_DATA info{};
    if ((!fmc && !supportedArchive) || WideToUtf8(name) != params.GetString("name") ||
        !GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &info) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
        ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("Invalid archive selection."));
        return;
    }
    const auto size = (static_cast<uint64_t>(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
    const auto ticks = (static_cast<uint64_t>(info.ftLastWriteTime.dwHighDateTime) << 32) |
        info.ftLastWriteTime.dwLowDateTime;
    const auto modified = static_cast<int64_t>(ticks / 10000) - 11644473600000LL;
    if (!size || size != static_cast<uint64_t>(params.GetInt("size")) || modified != params.GetInt("modified")) {
        ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("Archive changed. Select it again."));
        return;
    }
    std::string token, error;
    const bool ok = RegisterLargeDesktopOpenFile(app.backend_port, app.desktop_token, path, token, error,
        fmc ? DesktopFilePurpose::Fmc : purpose == "tsf" ? DesktopFilePurpose::Tsf : DesktopFilePurpose::Local);
    ResolveJsBridgeCall(app, callId, ok, JsonValue::MakeString(ok ? token : error));
}

void ProcessBridgeMessage(AppState& app, const BridgeMessage& message) {
    JsonValue msg;
    if (!JsonParser(message.json).Parse(msg) || msg.type != JsonValue::Type::Object) return;
    int64_t callId = msg.GetInt("id", 0);
    if (callId <= 0) return;
    std::string method = msg.GetString("method");
    const JsonValue* paramsPtr = msg.Get("params");
    JsonValue emptyObj = JsonValue::MakeObject();
    const JsonValue& params = (paramsPtr && paramsPtr->type == JsonValue::Type::Object) ? *paramsPtr : emptyObj;

    if (method == "get_preferences") {
        ResolveJsBridgeCall(app, callId, true, LoadDesktopPreferences());
    } else if (method == "update_preferences") {
        const JsonValue* patch = params.Get("patch");
        std::string error;
        const bool saved = patch && UpdateDesktopPreferences(*patch, error);
        if (saved && patch) {
            const JsonValue* theme = patch->Get("theme");
            if (theme && theme->type == JsonValue::Type::String) {
                ApplyMainWindowTheme(app, theme->str_val == "dark", true);
            }
            const JsonValue* zoom = patch->Get("zoom");
            if (zoom && zoom->type == JsonValue::Type::Int) {
                SetWebViewZoomPercent(app, static_cast<int>(zoom->int_val));
            }
        }
        ResolveJsBridgeCall(app, callId, saved, saved ? JsonValue::MakeBool(true) : JsonValue::MakeString(error.empty() ? "Preference update is invalid." : error));
    } else if (method == "reset_preference") {
        std::string error;
        const std::string key = params.GetString("key");
        const bool reset = ResetDesktopPreference(key, error);
        if (reset && key == "theme") ApplyMainWindowTheme(app, IsSystemDarkMode(), false);
        if (reset && key == "zoom") SetWebViewZoomPercent(app, 100);
        ResolveJsBridgeCall(app, callId, reset, reset ? JsonValue::MakeBool(true) : JsonValue::MakeString(error));
    } else if (method == "set_zoom") {
        const int percent = static_cast<int>(params.GetInt("percent", 100));
        SetWebViewZoomPercent(app, percent);
        ResolveJsBridgeCall(app, callId, true, JsonValue::MakeBool(true));
    } else if (method == "update_check") {
        if (!StartNativeUpdateWork(app, callId, false)) ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("An update operation is already running."));
    } else if (method == "update_download") {
        if (!StartNativeUpdateWork(app, callId, true)) ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("An update operation is already running."));
    } else if (method == "update_cancel") {
        app.update_cancelled.store(true);
        const bool cancelled = app.task_manager && !app.update_task_id.empty() && app.task_manager->Cancel(app.update_task_id);
        ResolveJsBridgeCall(app, callId, true, JsonValue::MakeBool(cancelled));
    } else if (method == "cancel_task") {
        const std::string taskId = params.GetString("task_id");
        const bool cancelled = app.task_manager && app.task_manager->Cancel(taskId);
        ResolveJsBridgeCall(app, callId, true, JsonValue::MakeBool(cancelled));
    } else if (method == "register_archive") {
        RegisterArchive(app, callId, message.selectedFile, params);
    } else if (method == "open_file") {
        ResolveJsBridgeCall(app, callId, true, HandleOpenFile(app, params));
    } else if (method == "save_file") {
        ResolveJsBridgeCall(app, callId, true, HandleSaveFile(app, params));
    } else if (method == "save_transfer") {
        StartNativeTransferSave(app, callId, params);
    } else if (method == "download_file") {
        ResolveJsBridgeCall(app, callId, true, HandleDownloadFile(params));
    } else if (method == "install_update") {
        const std::string attemptId = params.GetString("attempt_id");
        const auto activeTasks = app.task_manager ? app.task_manager->ActiveTasks() : std::vector<NativeTaskSnapshot>{};
        const bool conflictingTask = std::any_of(activeTasks.begin(), activeTasks.end(), [](const NativeTaskSnapshot& task) {
            return task.kind != "update";
        });
        if (conflictingTask) {
            ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("Finish or cancel active desktop tasks before installing the update."));
            return;
        }
        if (app.update_handoff_pending || attemptId.size() != 32 || !std::all_of(attemptId.begin(), attemptId.end(), [](unsigned char c) { return std::isxdigit(c) != 0; })) {
            ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("Invalid or overlapping update handoff"));
            return;
        }
        fs::path updates = GetAppDataDir() / L"updates";
        fs::path attemptDir = updates / Utf8ToWide(attemptId);
        std::string recordText;
        JsonValue record;
        if (updates.empty() || !ReadTextFileUtf8(attemptDir / L"handoff.json", recordText) ||
            !JsonParser(recordText).Parse(record) || record.GetInt("schema_version", 0) != 1 ||
            record.GetString("attempt_id") != attemptId) {
            ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("Staged update record is invalid"));
            return;
        }
        fs::path stagedHelper = attemptDir / L"FirewallMigrationToolUpdater.exe";
        if (!CopyFileW((GetExeDir() / L"FirewallMigrationToolUpdater.exe").c_str(), stagedHelper.c_str(), FALSE)) {
            ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("Could not stage the native update helper"));
            return;
        }
        std::wstring eventName = std::wstring(kUpdaterReadyEventPrefix) + Utf8ToWide(attemptId);
        HANDLE readyEvent = CreateEventW(nullptr, TRUE, FALSE, eventName.c_str());
        if (!readyEvent) {
            ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("Could not prepare native update handoff"));
            return;
        }
        std::wstring cmd = L"\"" + stagedHelper.wstring() + L"\" --attempt-id " + Utf8ToWide(attemptId) + L" --ready-event \"" + eventName + L"\" --launcher-pid " + std::to_wstring(GetCurrentProcessId()) + L" --backend-pid " + std::to_wstring(app.backend_process ? GetProcessId(app.backend_process) : 0) + L" --install-dir \"" + GetExeDir().wstring() + L"\"";
        std::vector<wchar_t> cmdBuf(cmd.begin(), cmd.end());
        cmdBuf.push_back(L'\0');
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        if (!CreateProcessW(stagedHelper.c_str(), cmdBuf.data(), nullptr, nullptr, FALSE, CREATE_NEW_PROCESS_GROUP, nullptr, attemptDir.c_str(), &si, &pi)) {
            RecordDiagnosticEvent("update_handoff_start_failed");
            CloseHandle(readyEvent);
            ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("Could not start the native updater"));
            return;
        }
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        RecordDiagnosticEvent("update_handoff_started");
        app.update_handoff_pending = true;
        std::thread([&app, readyEvent, callId]() {
            DWORD wait = WaitForSingleObject(readyEvent, 15000);
            CloseHandle(readyEvent);
            auto* result = new std::pair<int64_t, bool>(callId, wait == WAIT_OBJECT_0);
            if (!app.hwnd || !PostMessageW(app.hwnd, WM_APP_UPDATE_ACK, 0, reinterpret_cast<LPARAM>(result))) delete result;
        }).detach();
    } else if (method == "notify_complete") {
        if (app.hwnd && (GetForegroundWindow() != app.hwnd || app.is_minimized)) {
            FLASHWINFO fwi{};
            fwi.cbSize = sizeof(fwi);
            fwi.hwnd = app.hwnd;
            fwi.dwFlags = FLASHW_TRAY | FLASHW_TIMERNOFG;
            fwi.uCount = 3;
            fwi.dwTimeout = 0;
            FlashWindowEx(&fwi);
        }
        ResolveJsBridgeCall(app, callId, true, JsonValue::MakeBool(true));
    } else if (method == "startup_mark") {
        if (params.GetInt("generation", -1) != static_cast<int64_t>(app.backend_generation)) {
            ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("Stale backend generation"));
            return;
        }
        const std::string name = params.GetString("name");
        if (name == "frontend_runtime_initialized" || name == "first_paint" ||
            name == "frontend_shell_interactive" || name == "capabilities_success" ||
            name == "first_backend_operation_success") {
            RecordStartupEvent(name);
            if (name == "frontend_shell_interactive") app.shell_interactive = true;
            if (name == "capabilities_success") {
                app.capabilities_ready = true;
                KillTimer(app.hwnd, kBackendReadinessTimerId);
            }
            if (app.render_ready_event && app.shell_interactive && app.capabilities_ready) {
                RecordStartupEvent("updater_health_ready");
                SetEvent(app.render_ready_event);
            }
            ResolveJsBridgeCall(app, callId, true, JsonValue::MakeBool(true));
        } else {
            ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("Unknown startup milestone"));
        }
    } else if (method == "app_rendered") {
        if (params.GetInt("generation", -1) != static_cast<int64_t>(app.backend_generation)) {
            ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("Stale backend generation"));
            return;
        }
        app.shell_interactive = true;
        RecordStartupEvent("frontend_first_paint_acknowledged");
        RecordStartupEvent("frontend_shell_interactive");
        if (app.render_ready_event && app.capabilities_ready) {
            RecordStartupEvent("updater_health_ready");
            SetEvent(app.render_ready_event);
        }
        ResolveJsBridgeCall(app, callId, true, JsonValue::MakeBool(true));
    } else if (method == "backend_api_ready") {
        if (params.GetInt("generation", -1) != static_cast<int64_t>(app.backend_generation)) {
            ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("Stale backend generation"));
            return;
        }
        app.capabilities_ready = true;
        KillTimer(app.hwnd, kBackendReadinessTimerId);
        app.backend_health_failures = 0;
        SetTimer(app.hwnd, kBackendHealthPollTimerId, 15'000, nullptr);
        RecordStartupEvent("authenticated_api_ready");
        if (app.render_ready_event && app.shell_interactive) {
            RecordStartupEvent("updater_health_ready");
            SetEvent(app.render_ready_event);
        }
        ResolveJsBridgeCall(app, callId, true, JsonValue::MakeBool(true));
    } else {
        ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("Unknown desktop API method"));
    }
}

}  // namespace fwmigrate::launcher
