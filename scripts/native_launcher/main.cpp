#include "app_context.h"
#include "backend_process/backend_process.h"
#include "diagnostics/trace.h"
#include "tasks/task_manager.h"
#include "updater/coordinator.h"
#include "utilities/encoding.h"
#include "utilities/preferences.h"
#include "utilities/paths.h"
#include "webview/webview_host.h"
#include "window/window_manager.h"
#include "window/window_state.h"

#include <objbase.h>
#include <shellapi.h>
#include <shobjidl.h>

#include <algorithm>
#include <cstring>
#include <memory>
#include <string>

namespace {

bool HasBrowserFlag(int argc, wchar_t** argv) {
    for (int i = 1; i < argc; ++i) {
        if (wcscmp(argv[i], L"--browser") == 0) return true;
    }
    return false;
}

}  // namespace

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int) {
    using namespace fwmigrate::launcher;

    InitializeStartupTrace();
    RecordStartupEvent("launcher_entry");
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    RecordStartupEvent("com_initialized");
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    SetCurrentProcessExplicitAppUserModelID(kAppUserModelId);

    int argc = 0;
    wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    bool browserMode = argv ? HasBrowserFlag(argc, argv) : false;
    std::wstring renderEventName;
    if (argv) {
        for (int i = 1; i + 1 < argc; ++i) {
            if (_wcsicmp(argv[i], L"--render-ready-event") == 0) renderEventName = argv[i + 1];
        }
    }
    if (argv) LocalFree(argv);

    HANDLE updateMutex = OpenMutexW(SYNCHRONIZE | MUTEX_MODIFY_STATE, FALSE, kUpdateMutexName);
    if (updateMutex && renderEventName.empty()) {
        const DWORD updateWait = WaitForSingleObject(updateMutex, 5 * 60 * 1000);
        if (updateWait == WAIT_OBJECT_0 || updateWait == WAIT_ABANDONED) ReleaseMutex(updateMutex);
        CloseHandle(updateMutex);
        if (updateWait != WAIT_OBJECT_0 && updateWait != WAIT_ABANDONED) {
            MessageBoxW(nullptr, L"An update is still running. Try opening Firewall Migration Tool again after it finishes.", kWindowTitle, MB_OK | MB_ICONINFORMATION);
            CoUninitialize();
            return 1;
        }
    } else if (updateMutex) {
        CloseHandle(updateMutex);
    }

    const bool recoveredUpdate = renderEventName.empty() && LaunchPendingUpdateRecovery();
    RecordStartupEvent("update_recovery_complete");
    if (recoveredUpdate) {
        CoUninitialize();
        return 0;
    }

    AppState app;
    g_app = &app;
    if (!renderEventName.empty()) app.render_ready_event = OpenEventW(EVENT_MODIFY_STATE, FALSE, renderEventName.c_str());

    if (browserMode) {
        if (!SpawnBackendProcess(app, true)) {
            std::wstring errMsg =
                L"Failed to start local backend server.\n\nSee log:\n" +
                GetLauncherLogPath().wstring();
            MessageBoxW(nullptr, errMsg.c_str(), kWindowTitle, MB_OK | MB_ICONERROR);
            CoUninitialize();
            return 1;
        }
        std::wstring wurl = Utf8ToWide(app.backend_url);
        ShellExecuteW(nullptr, L"open", wurl.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        if (app.backend_process) {
            WaitForSingleObject(app.backend_process, INFINITE);
        }
        ShutdownBackend(app);
        CoUninitialize();
        return 0;
    }

    HANDLE singleInstanceMutex = nullptr;
    bool primaryInstance = false;
    for (int attempt = 0; attempt < 50; ++attempt) {
        singleInstanceMutex = CreateMutexW(nullptr, TRUE, FWMIGRATE_SINGLE_INSTANCE_MUTEX);
        if (!singleInstanceMutex) {
            RecordDiagnosticEvent("single_instance_mutex_failed");
            MessageBoxW(nullptr, L"Firewall Migration Tool could not establish its single-instance lock.",
                kWindowTitle, MB_OK | MB_ICONERROR);
            CoUninitialize();
            return 1;
        }
        if (GetLastError() != ERROR_ALREADY_EXISTS) {
            primaryInstance = true;
            break;
        }
        CloseHandle(singleInstanceMutex);
        singleInstanceMutex = nullptr;
        if (TryActivatePrimaryWindow()) {
            RecordDiagnosticEvent("activation_acknowledged");
            CoUninitialize();
            return 0;
        }
        Sleep(100);
    }
    if (!primaryInstance) {
        RecordDiagnosticEvent("activation_timeout");
        MessageBoxW(nullptr,
            L"Firewall Migration Tool is still starting or closing. Wait a moment, then try again.",
            kWindowTitle, MB_OK | MB_ICONINFORMATION);
        CoUninitialize();
        return 0;
    }
    RecordDiagnosticEvent("single_instance_primary_acquired");
    RecordStartupEvent("single_instance_ready");

    app.window_state = LoadWindowState();

    RECT workArea{0, 0, 1440, 900};
    HMONITOR primaryMon = MonitorFromPoint(POINT{0, 0}, MONITOR_DEFAULTTOPRIMARY);
    MONITORINFO mi{};
    mi.cbSize = sizeof(mi);
    if (GetMonitorInfoW(primaryMon, &mi)) {
        workArea = mi.rcWork;
    } else {
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &workArea, 0);
    }

    UINT sysDpi = GetDpiForSystem();
    if (sysDpi == 0) sysDpi = 96;
    const auto geometry = ComputeInitialWindowGeometry(app.window_state,
        workArea.left, workArea.top, workArea.right, workArea.bottom, sysDpi);
    app.window_state.width = geometry.logical_width;
    app.window_state.height = geometry.logical_height;
    const std::string savedTheme = LoadDesktopPreferences().GetString("theme");
    app.theme_preference_explicit = savedTheme == "light" || savedTheme == "dark";
    app.dark_theme = savedTheme == "dark" || (savedTheme != "light" && IsSystemDarkMode());

    app.icon = LoadIconW(hInstance, MAKEINTRESOURCEW(1));
    app.bg_brush = CreateSolidBrush(app.dark_theme ? RGB(15, 23, 42) : RGB(248, 250, 252));

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = MainWndProc;
    wc.hInstance = hInstance;
    wc.hIcon = app.icon;
    wc.hIconSm = app.icon;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = app.bg_brush;
    wc.lpszClassName = kWindowClassName;
    if (!RegisterClassExW(&wc)) {
        if (app.bg_brush) DeleteObject(app.bg_brush);
        if (singleInstanceMutex) CloseHandle(singleInstanceMutex);
        CoUninitialize();
        return 1;
    }

    app.hwnd = CreateWindowExW(
        0,
        kWindowClassName,
        kWindowTitle,
        WS_OVERLAPPEDWINDOW,
        geometry.x,
        geometry.y,
        geometry.width,
        geometry.height,
        nullptr,
        nullptr,
        hInstance,
        nullptr);
    if (!app.hwnd) {
        if (app.bg_brush) DeleteObject(app.bg_brush);
        if (singleInstanceMutex) CloseHandle(singleInstanceMutex);
        CoUninitialize();
        return 1;
    }

    RecordStartupEvent("native_window_created");

    app.task_manager = std::make_unique<NativeTaskManager>([&app](NativeTaskEvent event) {
        if (!app.hwnd) return;
        auto* payload = new NativeTaskEvent(std::move(event));
        if (!PostMessageW(app.hwnd, WM_APP_NATIVE_TASK, 0, reinterpret_cast<LPARAM>(payload))) delete payload;
    });

    ApplyDwmDarkMode(app.hwnd, app.dark_theme);
    ShowWindow(app.hwnd, app.window_state.maximized ? SW_SHOWMAXIMIZED : SW_SHOWNORMAL);
    UpdateWindow(app.hwnd);
    RecordStartupEvent("native_window_painted");
    RecordStartupEvent("native_window_shown");

    if (!SpawnBackendProcess(app, false)) {
        RecordStartupEvent("backend_spawn_failed");
        std::wstring errMsg =
            L"Failed to start local Firewall Migration Tool backend server.\n\nSee log:\n" +
            GetLauncherLogPath().wstring();
        MessageBoxW(
            app.hwnd,
            errMsg.c_str(),
            kWindowTitle,
            MB_OK | MB_ICONERROR);
        DestroyWindow(app.hwnd);
        if (app.bg_brush) DeleteObject(app.bg_brush);
        if (singleInstanceMutex) CloseHandle(singleInstanceMutex);
        CoUninitialize();
        return 1;
    }
    RecordStartupEvent("backend_spawned");

    InitializeWebView2(app);
    PostMessageW(app.hwnd, WM_APP_DEFERRED_INIT, 0, 0);

    MSG msg{};
    BOOL messageResult = 0;
    while ((messageResult = GetMessageW(&msg, nullptr, 0, 0)) > 0) {
        if (!msg.hwnd && msg.message == WM_APP_WEBVIEW_PROFILE_EXIT) {
            CompleteWebViewProfileCleanup(app, static_cast<DWORD>(msg.wParam));
            PostQuitMessage(0);
            continue;
        }
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    ShutdownBackend(app);
    if (app.browser_profile_cleanup_thread.joinable()) {
        app.browser_profile_cleanup_thread.join();
    }
    if (!app.webview_cleanup_completed)
        CompleteWebViewProfileCleanup(app, app.browser_profile_exit_wait_result.load());
    if (app.browser_process_exited_event) {
        CloseHandle(app.browser_process_exited_event);
        app.browser_process_exited_event = nullptr;
    }
    if (app.bg_brush) DeleteObject(app.bg_brush);
    if (app.render_ready_event) CloseHandle(app.render_ready_event);
    if (singleInstanceMutex) CloseHandle(singleInstanceMutex);
    CoUninitialize();
    return 0;
}
