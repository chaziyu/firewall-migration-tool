#include "window_manager.h"

#include "../backend_process/backend_process.h"
#include "../bridge/js_bridge.h"
#include "../diagnostics/trace.h"
#include "../utilities/encoding.h"
#include "../utilities/json.h"
#include "../utilities/paths.h"
#include "../webview/webview_host.h"

#include <shellapi.h>

#include <algorithm>
#include <string>
#include <utility>
#include <vector>

namespace fwmigrate::launcher {

void AddTrayIcon(AppState& app) {
    if (!app.hwnd || app.tray_icon_added) return;
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = app.hwnd;
    nid.uID = kTrayIconId;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_APP_TRAY_ICON;
    nid.hIcon = app.icon ? app.icon : LoadIconW(nullptr, IDI_APPLICATION);
    wcsncpy_s(nid.szTip, kWindowTitle, _TRUNCATE);
    app.tray_icon_added = Shell_NotifyIconW(NIM_ADD, &nid) != FALSE;
}

void RemoveTrayIcon(AppState& app) {
    if (!app.hwnd || !app.tray_icon_added) return;
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = app.hwnd;
    nid.uID = kTrayIconId;
    Shell_NotifyIconW(NIM_DELETE, &nid);
    app.tray_icon_added = false;
}

void UpdateTaskbarProgress(AppState& app) {
    if (!app.taskbar_list || !app.hwnd) return;
    KillTimer(app.hwnd, kTaskbarResetTimer);
    const auto active = app.task_manager ? app.task_manager->ActiveTasks() : std::vector<NativeTaskSnapshot>{};
    if (active.empty()) {
        app.taskbar_list->SetProgressState(app.hwnd, TBPF_NOPROGRESS);
        return;
    }
    bool determinate = true;
    ULONGLONG completed = 0;
    ULONGLONG total = 0;
    for (const auto& task : active) {
        if (!task.total) { determinate = false; break; }
        completed += task.completed;
        total += task.total;
    }
    if (!determinate || !total) {
        app.taskbar_list->SetProgressState(app.hwnd, TBPF_INDETERMINATE);
        return;
    }
    app.taskbar_list->SetProgressState(app.hwnd, TBPF_NORMAL);
    app.taskbar_list->SetProgressValue(app.hwnd, (std::min)(completed, total), total);
}

void NotifyNativeTask(AppState& app, const NativeTaskEvent& event) {
    if (!app.tray_icon_added || !app.hwnd) return;
    const bool finished = event.task.state == "completed" || event.task.state == "failed";
    const bool updateReady = event.task.kind == "update" && event.task.phase == "ready";
    const bool taskNotice = event.task.kind == "export" && finished;
    const bool updateFailure = event.task.kind == "update" && event.task.state == "failed";
    if (!taskNotice && !updateReady && !updateFailure) return;
    const bool failed = event.task.state == "failed";
    NOTIFYICONDATAW notification{};
    notification.cbSize = sizeof(notification);
    notification.hWnd = app.hwnd;
    notification.uID = kTrayIconId;
    notification.uFlags = NIF_INFO;
    notification.dwInfoFlags = failed ? NIIF_WARNING : NIIF_INFO;
    const wchar_t* title = event.task.kind == "update" ? L"Firewall Migration Tool update" : L"Firewall Migration Tool export";
    const wchar_t* body = failed
        ? L"The task could not finish. Check the app for details."
        : (updateReady ? L"A verified update is ready to install." : L"Your file is ready.");
    wcsncpy_s(notification.szInfoTitle, title, _TRUNCATE);
    wcsncpy_s(notification.szInfo, body, _TRUNCATE);
    Shell_NotifyIconW(NIM_MODIFY, &notification);
}

bool ShowAndFocusMainWindow(AppState& app) {
    if (!app.hwnd || app.shutdown_started || app.installation_shutdown || !IsWindow(app.hwnd)) return false;
    app.backend_tray = false;
    KillTimer(app.hwnd, kBackendPolicyTimerId);
    RefreshBackendPolicy(app);
    CancelWebViewBackgroundMemoryTarget(app);
    if (app.webview_ctrl) {
        app.webview_ctrl->put_IsVisible(TRUE);
    }
    ShowWindow(app.hwnd, app.window_state.maximized ? SW_SHOWMAXIMIZED : SW_SHOWNORMAL);
    if (IsIconic(app.hwnd)) {
        ShowWindow(app.hwnd, SW_RESTORE);
    }
    ResizeWebViewToClient(app);
    SetForegroundWindow(app.hwnd);
    return IsWindowVisible(app.hwnd) != FALSE;
}

bool IsCurrentLauncherWindow(HWND hwnd) {
    if (!hwnd || !IsWindow(hwnd)) return false;
    DWORD processId = 0;
    GetWindowThreadProcessId(hwnd, &processId);
    if (!processId || processId == GetCurrentProcessId()) return false;
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, processId);
    if (!process) return false;
    std::wstring imagePath(32768, L'\0');
    DWORD length = static_cast<DWORD>(imagePath.size());
    const bool queried = QueryFullProcessImageNameW(process, 0, imagePath.data(), &length) != FALSE;
    CloseHandle(process);
    if (!queried || length == 0) return false;
    imagePath.resize(length);
    std::wstring currentPath(32768, L'\0');
    const DWORD currentLength = GetModuleFileNameW(nullptr, currentPath.data(), static_cast<DWORD>(currentPath.size()));
    if (!currentLength || currentLength >= currentPath.size()) return false;
    currentPath.resize(currentLength);
    return _wcsicmp(imagePath.c_str(), currentPath.c_str()) == 0;
}

bool TryActivatePrimaryWindow() {
    HWND existing = FindWindowW(kWindowClassName, nullptr);
    if (!IsCurrentLauncherWindow(existing)) return false;
    DWORD_PTR acknowledgement = 0;
    const LRESULT sent = SendMessageTimeoutW(existing, WM_APP_SHOW_WINDOW, 0, 0,
        SMTO_ABORTIFHUNG | SMTO_BLOCK, 100, &acknowledgement);
    return sent != 0 && acknowledgement == 1;
}

void HideToTrayAndReset(AppState& app) {
    if (!app.hwnd) return;
    SaveWindowState(app.window_state);
    if (app.webview) {
        app.webview->PostWebMessageAsString(L"reset-workspace");
    }
    if (app.webview_ctrl) {
        app.webview_ctrl->put_IsVisible(FALSE);
    }
    ScheduleWebViewBackgroundMemoryTarget(app);
    ShowWindow(app.hwnd, SW_HIDE);
    app.backend_tray = SetTimer(app.hwnd, kBackendPolicyTimerId, 5000, nullptr) != 0;
    RefreshBackendPolicy(app);
}

void ShowTrayContextMenu(AppState& app) {
    if (!app.hwnd) return;
    HMENU menu = CreatePopupMenu();
    if (!menu) return;
    AppendMenuW(menu, MF_STRING, IDM_TRAY_OPEN, L"Open Firewall Migration Tool");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, IDM_TRAY_QUIT, L"Quit");
    SetMenuDefaultItem(menu, IDM_TRAY_OPEN, FALSE);
    POINT pt{};
    GetCursorPos(&pt);
    SetForegroundWindow(app.hwnd);
    TrackPopupMenu(menu, TPM_RIGHTBUTTON | TPM_BOTTOMALIGN, pt.x, pt.y, 0, app.hwnd, nullptr);
    PostMessageW(app.hwnd, WM_NULL, 0, 0);
    DestroyMenu(menu);
}

bool IsSystemDarkMode() {
    DWORD light_theme = 1;
    DWORD size = sizeof(light_theme);
    LSTATUS status = RegGetValueW(
        HKEY_CURRENT_USER,
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
        L"AppsUseLightTheme",
        RRF_RT_REG_DWORD,
        nullptr,
        &light_theme,
        &size);
    return status == ERROR_SUCCESS && light_theme == 0;
}

void ApplyDwmDarkMode(HWND hwnd, bool darkMode) {
    HMODULE dwmapi = LoadLibraryW(L"dwmapi.dll");
    if (!dwmapi) return;

    using DwmSetWindowAttributeFn = HRESULT(WINAPI*)(HWND, DWORD, LPCVOID, DWORD);
    auto set_attr = reinterpret_cast<DwmSetWindowAttributeFn>(
        GetProcAddress(dwmapi, "DwmSetWindowAttribute"));
    if (set_attr) {
        BOOL use_dark = darkMode ? TRUE : FALSE;
        constexpr DWORD kDwmwaUseImmersiveDarkMode = 20;
        constexpr DWORD kDwmwaUseImmersiveDarkModeBefore20H1 = 19;
        if (FAILED(set_attr(hwnd, kDwmwaUseImmersiveDarkMode, &use_dark, sizeof(use_dark)))) {
            set_attr(hwnd, kDwmwaUseImmersiveDarkModeBefore20H1, &use_dark, sizeof(use_dark));
        }
    }
    FreeLibrary(dwmapi);
}

void ApplyMainWindowTheme(AppState& app, bool darkMode, bool preferenceExplicit) {
    app.dark_theme = darkMode;
    app.theme_preference_explicit = preferenceExplicit;
    HBRUSH replacement = CreateSolidBrush(darkMode ? RGB(15, 23, 42) : RGB(248, 250, 252));
    if (replacement) {
        SetClassLongPtrW(app.hwnd, GCLP_HBRBACKGROUND, reinterpret_cast<LONG_PTR>(replacement));
        if (app.bg_brush) DeleteObject(app.bg_brush);
        app.bg_brush = replacement;
    }
    SetWebViewDefaultBackgroundColor(app);
    ApplyDwmDarkMode(app.hwnd, darkMode);
    InvalidateRect(app.hwnd, nullptr, TRUE);
}

LRESULT CALLBACK MainWndProc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    AppState* app = g_app;
    switch (msg) {
        case WM_PAINT: {
            const LRESULT result = DefWindowProcW(hwnd, msg, wparam, lparam);
            if (app && !g_native_first_paint_recorded && IsWindowVisible(hwnd)) {
                g_native_first_paint_recorded = true;
                RecordStartupEvent("native_first_paint");
            }
            return result;
        }
        case WM_GETMINMAXINFO: {
            auto* mmi = reinterpret_cast<MINMAXINFO*>(lparam);
            UINT dpi = GetDpiForWindow(hwnd);
            if (dpi == 0) dpi = 96;
            mmi->ptMinTrackSize.x = MulDiv(800, static_cast<int>(dpi), 96);
            mmi->ptMinTrackSize.y = MulDiv(600, static_cast<int>(dpi), 96);
            return 0;
        }
        case WM_SIZE: {
            if (!app) break;
            if (wparam == SIZE_MINIMIZED) {
                app->is_minimized = true;
                ScheduleWebViewBackgroundMemoryTarget(*app);
            } else if (wparam == SIZE_MAXIMIZED) {
                app->is_minimized = false;
                CancelWebViewBackgroundMemoryTarget(*app);
                app->window_state.maximized = true;
            } else if (wparam == SIZE_RESTORED) {
                app->is_minimized = false;
                CancelWebViewBackgroundMemoryTarget(*app);
                app->window_state.maximized = false;
                RECT rc{};
                if (GetWindowRect(hwnd, &rc)) {
                    UINT dpi = GetDpiForWindow(hwnd);
                    if (dpi == 0) dpi = 96;
                    int logicalW = MulDiv(rc.right - rc.left, 96, static_cast<int>(dpi));
                    int logicalH = MulDiv(rc.bottom - rc.top, 96, static_cast<int>(dpi));
                    if (logicalW >= 400 && logicalH >= 300) {
                        app->window_state.width = logicalW;
                        app->window_state.height = logicalH;
                    }
                }
            }
            ResizeWebViewToClient(*app);
            return 0;
        }
        case WM_ACTIVATE:
            if (app) {
                if (LOWORD(wparam) == WA_INACTIVE) ScheduleWebViewBackgroundMemoryTarget(*app);
                else CancelWebViewBackgroundMemoryTarget(*app);
            }
            break;
        case WM_SHOWWINDOW:
            if (app) {
                if (wparam) {
                    app->backend_tray = false;
                    KillTimer(hwnd, kBackendPolicyTimerId);
                    RefreshBackendPolicy(*app);
                    CancelWebViewBackgroundMemoryTarget(*app);
                }
                else ScheduleWebViewBackgroundMemoryTarget(*app);
            }
            break;
        case WM_APP_DEFERRED_INIT:
            if (app && !app->shutdown_started) {
                if (!app->taskbar_list &&
                    SUCCEEDED(CoCreateInstance(CLSID_TaskbarList, nullptr, CLSCTX_INPROC_SERVER,
                        IID_PPV_ARGS(app->taskbar_list.GetAddressOf()))) &&
                    FAILED(app->taskbar_list->HrInit())) {
                    app->taskbar_list.Reset();
                }
                RecordStartupEvent("taskbar_initialized");
                AddTrayIcon(*app);
                RecordStartupEvent("tray_icon_initialized");
            }
            return 0;
        case WM_APP_BACKEND_ACTIVITY:
            if (app && wparam == app->backend_generation && app->backend_stdin_write) {
                app->backend_idle = lparam != 0;
                RefreshBackendPolicy(*app);
                if (!app->backend_idle) {
                    DWORD written = 0;
                    WriteFile(app->backend_stdin_write, "R", 1, &written, nullptr);
                }
            }
            return 0;
        case WM_TIMER:
            if (app && wparam == kBackendPolicyTimerId) {
                RefreshBackendPolicy(*app);
                return 0;
            }
            if (app && wparam == kWebViewMemoryPolicyTimerId) {
                KillTimer(hwnd, kWebViewMemoryPolicyTimerId);
                if (!IsWindowVisible(hwnd) || IsIconic(hwnd) || GetForegroundWindow() != hwnd) {
                    SetWebViewMemoryTargetLevel(*app, COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW);
                } else {
                    SetWebViewMemoryTargetLevel(*app, COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL);
                }
                return 0;
            }
            if (wparam == kTaskbarResetTimer && app && app->taskbar_list) {
                KillTimer(hwnd, kTaskbarResetTimer);
                app->taskbar_list->SetProgressState(hwnd, TBPF_NOPROGRESS);
                return 0;
            }
            if (app && wparam == kBackendRecoveryTimerId) {
                AttemptBackendRecovery(*app);
                return 0;
            }
            if (app && wparam == kBackendHealthPollTimerId && app->backend_ready && app->capabilities_ready) {
                StartBackendHealthProbe(*app);
                return 0;
            }
            if (app && wparam == kBackendReadinessTimerId && !app->capabilities_ready) {
                KillTimer(hwnd, kBackendReadinessTimerId);
                RecordStartupEvent("authenticated_api_readiness_timed_out");
                ScheduleBackendRecovery(*app, app->backend_generation);
                return 0;
            }
            break;
        case WM_MOVE:
            if (app && app->webview_ctrl) {
                app->webview_ctrl->NotifyParentWindowPositionChanged();
            }
            return 0;
        case WM_APP_BACKEND_READY: {
            auto* payload = reinterpret_cast<BackendReadyPayload*>(lparam);
            if (payload) {
                if (app && payload->generation == app->backend_generation && !app->shutdown_started) {
                    app->backend_url = std::move(payload->url);
                    app->backend_port = payload->port;
                    app->backend_ready = true;
                    RecordStartupEvent("backend_http_bound");
                    if (app->backend_recovery_pending) {
                        app->backend_recovery_pending = false;
                        SetWindowTextW(hwnd, kWindowTitle);
                        if (app->backend_recovery_notice) {
                            app->backend_recovery_notice = false;
                            MessageBoxW(
                                hwnd,
                                L"The local backend restarted. Any unfinished operation was interrupted and was not replayed. Review the workspace before continuing.",
                                kWindowTitle,
                                MB_OK | MB_ICONWARNING);
                        }
                    }
                    if (app->backend_generation == 1) TryNavigateWhenReady(*app);
                    else RefreshBridgeBackendGeneration(*app);
                }
                delete payload;
            }
            return 0;
        }
        case WM_APP_BACKEND_FAILED:
            if (app && static_cast<uint64_t>(wparam) == app->backend_generation && !app->backend_ready) {
                RecordStartupEvent("backend_ready_pipe_closed");
                ScheduleBackendRecovery(*app, app->backend_generation);
            }
            return 0;
        case WM_APP_BACKEND_EXITED:
            if (app && static_cast<uint64_t>(wparam) == app->backend_generation && !app->force_quit && app->backend_process &&
                WaitForSingleObject(app->backend_process, 0) == WAIT_OBJECT_0) {
                RecordStartupEvent("backend_process_exited");
                ScheduleBackendRecovery(*app, app->backend_generation);
            }
            return 0;
        case WM_APP_BACKEND_HEALTH_RESULT: {
            auto* payload = reinterpret_cast<BackendHealthPayload*>(lparam);
            if (!payload) return 0;
            if (app) app->backend_health_result_pending.store(false);
            if (app && payload->generation == app->backend_generation && !app->shutdown_started) {
                if (app->backend_health_probe_thread.joinable() && !app->backend_health_probe_running.load()) {
                    app->backend_health_probe_thread.join();
                }
                if (payload->healthy) {
                    app->backend_health_failures = 0;
                    RecordStartupEvent("backend_health_probe_success");
                } else {
                    ++app->backend_health_failures;
                    RecordStartupEvent("backend_health_probe_failed");
                    if (app->backend_health_failures >= 3) {
                        ScheduleBackendRecovery(*app, app->backend_generation);
                    }
                }
            }
            delete payload;
            return 0;
        }
        case WM_SETTINGCHANGE:
            if (lparam != 0 && _wcsicmp(reinterpret_cast<LPCWSTR>(lparam), L"ImmersiveColorSet") == 0) {
                if (app && !app->theme_preference_explicit) {
                    ApplyMainWindowTheme(*app, IsSystemDarkMode(), false);
                } else {
                    ApplyDwmDarkMode(hwnd, app ? app->dark_theme : IsSystemDarkMode());
                }
            }
            return 0;
        case WM_DPICHANGED: {
            const auto* suggested = reinterpret_cast<const RECT*>(lparam);
            if (suggested) {
                SetWindowPos(
                    hwnd,
                    nullptr,
                    suggested->left,
                    suggested->top,
                    suggested->right - suggested->left,
                    suggested->bottom - suggested->top,
                    SWP_NOZORDER | SWP_NOACTIVATE);
            }
            if (app) {
                ResizeWebViewToClient(*app);
            }
            return 0;
        }
        case WM_APP_BRIDGE_CALL: {
            auto* payload = reinterpret_cast<BridgeMessage*>(lparam);
            if (payload) {
                if (app && !app->installation_shutdown && !app->shutdown_started) {
                    // A bridge call can start a worker before its first task notification.
                    RefreshBackendPolicy(*app, true);
                    ProcessBridgeMessage(*app, *payload);
                }
                delete payload;
            }
            return 0;
        }
        case WM_APP_NATIVE_TASK: {
            auto* event = reinterpret_cast<NativeTaskEvent*>(lparam);
            if (event && app) {
                if (app->taskbar_list && app->hwnd && event->task.state == "failed") {
                    KillTimer(app->hwnd, kTaskbarResetTimer);
                    app->taskbar_list->SetProgressState(app->hwnd, TBPF_ERROR);
                    SetTimer(app->hwnd, kTaskbarResetTimer, 2500, nullptr);
                } else {
                    UpdateTaskbarProgress(*app);
                }
                RefreshBackendPolicy(*app);
                NotifyNativeTask(*app, *event);
            }
            if (event && app && app->webview) {
                JsonValue task = JsonValue::MakeObject();
                task.obj_val["task_id"] = JsonValue::MakeString(event->task.id);
                task.obj_val["kind"] = JsonValue::MakeString(event->task.kind);
                task.obj_val["state"] = JsonValue::MakeString(event->task.state);
                task.obj_val["phase"] = JsonValue::MakeString(event->task.phase);
                task.obj_val["completed"] = JsonValue::MakeInt(static_cast<int64_t>(event->task.completed));
                task.obj_val["total"] = JsonValue::MakeInt(static_cast<int64_t>(event->task.total));
                task.obj_val["message"] = JsonValue::MakeString(event->task.message);
                task.obj_val["cancellable"] = JsonValue::MakeBool(event->task.cancellable);
                const std::string serialized = JsonSerialize(task);
                const std::string script = "window.__fwNativeEvent && window.__fwNativeEvent('native_task',JSON.parse(" + JsonEscape(serialized) + "));";
                app->webview->ExecuteScript(Utf8ToWide(script).c_str(), nullptr);
                if (event->task.kind == "update" && !event->task.phase.empty()) {
                    JsonValue progress = JsonValue::MakeObject();
                    progress.obj_val["state"] = JsonValue::MakeString(event->task.phase);
                    progress.obj_val["received"] = JsonValue::MakeInt(static_cast<int64_t>(event->task.completed));
                    progress.obj_val["total"] = JsonValue::MakeInt(static_cast<int64_t>(event->task.total));
                    progress.obj_val["message"] = JsonValue::MakeString(event->task.message);
                    const std::string updateScript = "window.__fwNativeEvent && window.__fwNativeEvent('update_progress',JSON.parse(" + JsonEscape(JsonSerialize(progress)) + "));";
                    app->webview->ExecuteScript(Utf8ToWide(updateScript).c_str(), nullptr);
                }
                if (event->has_result && event->call_id > 0) {
                    ResolveJsBridgeCall(*app, event->call_id, event->ok, event->result);
                }
                if (event->task.kind == "update" &&
                    (event->task.state == "completed" || event->task.state == "failed" || event->task.state == "cancelled")) {
                    app->update_busy.store(false);
                    app->update_task_id.clear();
                }
            }
            delete event;
            return 0;
        }
        case WM_APP_UPDATE_ACK: {
            auto* result = reinterpret_cast<std::pair<int64_t, bool>*>(lparam);
            if (result && app) {
                app->update_handoff_pending = false;
                if (result->second) {
                    RecordDiagnosticEvent("update_handoff_acknowledged");
                    JsonValue payload = JsonValue::MakeObject();
                    payload.obj_val["ok"] = JsonValue::MakeBool(true);
                    payload.obj_val["message"] = JsonValue::MakeString("Closing Firewall Migration Tool…");
                    ResolveJsBridgeCall(*app, result->first, true, payload);
                    app->force_quit = true;
                    PostMessageW(hwnd, WM_CLOSE, 0, 0);
                } else {
                    RecordDiagnosticEvent("update_handoff_failed");
                    ResolveJsBridgeCall(*app, result->first, false, JsonValue::MakeString("Native updater did not acknowledge startup. The app is still running."));
                }
            }
            delete result;
            return 0;
        }
        case WM_APP_SHOW_WINDOW:
            if (app && ShowAndFocusMainWindow(*app)) {
                RecordDiagnosticEvent("activation_acknowledged");
                return 1;
            }
            RecordDiagnosticEvent("activation_rejected");
            return 0;
        case WM_APP_TRAY_ICON: {
            if (!app) return 0;
            UINT trayMsg = LOWORD(lparam);
            if (trayMsg == WM_LBUTTONUP || trayMsg == WM_LBUTTONDBLCLK) {
                ShowAndFocusMainWindow(*app);
            } else if (trayMsg == WM_RBUTTONUP || trayMsg == WM_CONTEXTMENU) {
                ShowTrayContextMenu(*app);
            }
            return 0;
        }
        case WM_COMMAND:
            if (app) {
                UINT cmd = LOWORD(wparam);
                if (cmd == IDM_TRAY_OPEN) {
                    ShowAndFocusMainWindow(*app);
                    return 0;
                }
                if (cmd == IDM_TRAY_QUIT) {
                    app->force_quit = true;
                    DestroyWindow(hwnd);
                    return 0;
                }
            }
            break;
        case WM_CLOSE:
            if (app && app->webview_ready && app->tray_icon_added && !app->force_quit) {
                HideToTrayAndReset(*app);
                return 0;
            }
            if (app) {
                SaveWindowState(app->window_state);
            }
            DestroyWindow(hwnd);
            return 0;
        case WM_QUERYENDSESSION:
            // Restart Manager needs an immediate decision. Do not do cleanup
            // until WM_ENDSESSION confirms that the request was not cancelled.
            return TRUE;
        case WM_ENDSESSION:
            if (wparam) {
                if (app && (lparam & ENDSESSION_CLOSEAPP)) {
                    app->installation_shutdown = true;
                    app->force_quit = true;
                    app->backend_recovery_pending = false;
                    RecordDiagnosticEvent("installer_shutdown_requested");
                    // Return promptly to Restart Manager; ordinary WM_CLOSE
                    // now bypasses the tray and runs the existing exit path.
                    PostMessageW(hwnd, WM_CLOSE, 0, 0);
                    return 0;
                }
                if (app) {
                    app->force_quit = true;
                    SaveWindowState(app->window_state);
                    RemoveTrayIcon(*app);
                }
                DestroyWindow(hwnd);
            }
            return 0;
        case WM_DESTROY:
            if (app) {
                app->shutdown_started = true;
                app->backend_recovery_pending = false;
                KillTimer(hwnd, kBackendRecoveryTimerId);
                KillTimer(hwnd, kBackendReadinessTimerId);
                KillTimer(hwnd, kBackendPolicyTimerId);
                KillTimer(hwnd, kBackendHealthPollTimerId);
                KillTimer(hwnd, kWebViewMemoryPolicyTimerId);
                app->update_cancelled.store(true);
                if (app->installation_shutdown && app->job_object) {
                    // Release backend requests before joining native workers.
                    // The installer owns the outer process-exit deadline.
                    RecordDiagnosticEvent("installer_shutdown_backend_job_close");
                    CloseHandle(app->job_object);
                    app->job_object = nullptr;
                }
                if (app->task_manager) app->task_manager->Shutdown(true);
                MSG taskMessage{};
                while (PeekMessageW(&taskMessage, hwnd, WM_APP_NATIVE_TASK, WM_APP_NATIVE_TASK, PM_REMOVE)) {
                    delete reinterpret_cast<NativeTaskEvent*>(taskMessage.lParam);
                }
                if (app->job_object) {
                    CloseHandle(app->job_object);
                    app->job_object = nullptr;
                }
                SaveWindowState(app->window_state);
                RemoveTrayIcon(*app);
                if (app->webview) {
                    app->webview->Release();
                    app->webview = nullptr;
                }
                if (app->webview_ctrl) {
                    app->webview_ctrl->Close();
                    app->webview_ctrl->Release();
                    app->webview_ctrl = nullptr;
                }
                if (app->browser_process_exit_registered && app->browser_process_exited_event) {
                    const HANDLE browserExited = app->browser_process_exited_event;
                    const DWORD mainThreadId = GetCurrentThreadId();
                    try {
                        app->browser_profile_cleanup_thread = std::thread(
                            [app, browserExited, mainThreadId]() {
                                // Keep the environment and its event registration alive
                                // while the UI thread pumps the STA for BrowserProcessExited.
                                const DWORD result = WaitForSingleObject(browserExited, kWebViewShutdownWaitMs);
                                app->browser_profile_exit_wait_result.store(result);
                                if (!PostThreadMessageW(mainThreadId, WM_APP_WEBVIEW_PROFILE_EXIT, result, 0)) {
                                    PostThreadMessageW(mainThreadId, WM_QUIT, 0, 0);
                                }
                            });
                    } catch (...) {
                        RecordStartupEvent("webview_profile_cleanup_worker_failed");
                        PostQuitMessage(0);
                    }
                } else {
                    app->browser_profile_exit_wait_result.store(WAIT_FAILED);
                    PostQuitMessage(0);
                }
                return 0;
            }
        default:
            break;
    }
    return DefWindowProcW(hwnd, msg, wparam, lparam);
}

}  // namespace fwmigrate::launcher
