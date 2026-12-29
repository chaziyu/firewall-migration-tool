#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <shobjidl.h>
#include <wrl/client.h>

#include "WebView2.h"

#include "tasks/task_manager.h"
#include "window/window_state.h"

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#ifndef FWMIGRATE_SINGLE_INSTANCE_MUTEX
#ifdef FWMIGRATE_ACCEPTANCE_BUILD
#define FWMIGRATE_SINGLE_INSTANCE_MUTEX L"Local\\FirewallMigrationTool_Acceptance_SingleInstance"
#else
#define FWMIGRATE_SINGLE_INSTANCE_MUTEX L"Local\\FirewallMigrationTool_SingleInstance"
#endif
#endif

#ifndef FWMIGRATE_TRUSTED_PUBLISHER_SHA1
#define FWMIGRATE_TRUSTED_PUBLISHER_SHA1 0
#endif
#define FWMIGRATE_STRINGIFY_VALUE(value) #value
#define FWMIGRATE_STRINGIFY(value) FWMIGRATE_STRINGIFY_VALUE(value)

#if defined(FWMIGRATE_TEST_UPDATE_FIXTURE) && !defined(FWMIGRATE_ACCEPTANCE_BUILD)
#error FWMIGRATE_TEST_UPDATE_FIXTURE is restricted to isolated acceptance builds.
#endif

namespace fwmigrate::launcher {

namespace fs = std::filesystem;

inline constexpr UINT WM_APP_BACKEND_READY = WM_APP + 1;
inline constexpr UINT WM_APP_BACKEND_FAILED = WM_APP + 2;
inline constexpr UINT WM_APP_BRIDGE_CALL = WM_APP + 3;
inline constexpr UINT WM_APP_SHOW_WINDOW = WM_APP + 4;
inline constexpr UINT WM_APP_TRAY_ICON = WM_APP + 5;
inline constexpr UINT WM_APP_UPDATE_ACK = WM_APP + 6;
inline constexpr UINT WM_APP_UPDATE_WORK_DONE = WM_APP + 7;
inline constexpr UINT WM_APP_UPDATE_PROGRESS = WM_APP + 8;
inline constexpr UINT WM_APP_BACKEND_EXITED = WM_APP + 9;
inline constexpr UINT WM_APP_BACKEND_HEALTH_RESULT = WM_APP + 10;
inline constexpr UINT WM_APP_NATIVE_TASK = WM_APP + 11;
inline constexpr UINT WM_APP_BACKEND_ACTIVITY = WM_APP + 13;
inline constexpr UINT_PTR kBackendPolicyTimerId = 41005;
inline constexpr UINT WM_APP_WEBVIEW_PROFILE_EXIT = WM_APP + 12;
inline constexpr UINT WM_APP_DEFERRED_INIT = WM_APP + 14;

inline constexpr DWORD kWebViewShutdownWaitMs = 10'000;
inline constexpr UINT_PTR kBackendRecoveryTimerId = 41001;
inline constexpr UINT_PTR kBackendReadinessTimerId = 41002;
inline constexpr UINT_PTR kBackendHealthPollTimerId = 41003;
inline constexpr UINT_PTR kTaskbarResetTimer = 1;

inline constexpr UINT kTrayIconId = 1;
inline constexpr UINT IDM_TRAY_OPEN = 40001;
inline constexpr UINT IDM_TRAY_QUIT = 40002;

inline constexpr uint64_t kMaxDesktopSaveBytes = 100ULL * 1024ULL * 1024ULL;
inline constexpr size_t kMaxNativeBridgeMessageChars =
    static_cast<size_t>(kMaxDesktopSaveBytes * 4ULL / 3ULL + 16ULL * 1024ULL);
inline constexpr uint64_t kMaxDesktopInlineOpenBytes = 8ULL * 1024ULL * 1024ULL;

inline constexpr wchar_t kUpdateHost[] = L"firewall-migration-tool-cloudflare.23120943.workers.dev";
inline constexpr size_t kMaxReleaseMetadataBytes = 2 * 1024 * 1024;
inline constexpr size_t kMaxChecksumManifestBytes = 1024 * 1024;
inline constexpr uint64_t kMaxInstallerBytes = 2ULL * 1024ULL * 1024ULL * 1024ULL;

struct BrowserExitEventHandle {
    explicit BrowserExitEventHandle(HANDLE value) : handle(value) {}
    ~BrowserExitEventHandle() { if (handle) CloseHandle(handle); }
    HANDLE handle = nullptr;
};

struct AppState {
    HWND hwnd = nullptr;
    HICON icon = nullptr;
    HBRUSH bg_brush = nullptr;

    WindowState window_state{};
    bool is_minimized = false;
    bool dark_theme = false;
    bool theme_preference_explicit = false;
    bool tray_icon_added = false;
    bool force_quit = false;
    bool installation_shutdown = false;
    bool shutdown_started = false;
    bool backend_recovery_pending = false;
    bool backend_recovery_notice = false;

    HANDLE job_object = nullptr;
    bool backend_idle = false;
    bool backend_tray = false;
    bool backend_eco = false;
    bool backend_low_memory = false;
    bool backend_power_supported = true;
    bool backend_memory_supported = true;
    ULONGLONG backend_idle_since = 0;
    HANDLE backend_process = nullptr;
    HANDLE render_ready_event = nullptr;
    HANDLE backend_stdin_write = nullptr;
    HANDLE backend_stdout_read = nullptr;
    HANDLE browser_process_exited_event = nullptr;
    Microsoft::WRL::ComPtr<ICoreWebView2Environment5> webview_env5;
    EventRegistrationToken browser_process_exit_token{};
    std::atomic<DWORD> browser_profile_exit_wait_result{WAIT_FAILED};
    std::thread stdout_thread;
    std::thread backend_health_probe_thread;
    std::atomic<bool> backend_health_probe_running{false};
    std::atomic<bool> backend_health_result_pending{false};
    std::thread browser_profile_cleanup_thread;
    bool browser_process_exit_registered = false;
    bool webview_cleanup_completed = false;
    std::wstring backend_generation_script_id;

    std::string desktop_token;
    std::string backend_url;
    uint16_t backend_port = 0;
    uint64_t backend_generation = 0;
    std::vector<ULONGLONG> backend_restart_times_ms;
    unsigned int backend_health_failures = 0;
    bool backend_ready = false;
    bool webview_ready = false;
    bool navigated = false;
    bool shell_interactive = false;
    bool capabilities_ready = false;
    bool update_handoff_pending = false;

    std::mutex update_mutex;
    std::unique_ptr<NativeTaskManager> task_manager;
    std::atomic<bool> update_cancelled{false};
    std::atomic<bool> update_busy{false};
    std::string update_task_id;
    std::string update_attempt_id;
    std::string update_asset_path;
    std::string update_sums_path;
    std::string update_installer_name;
    std::string update_latest_version;
    uint64_t update_installer_size = 0;
    bool update_is_available = false;

    fs::path webview_user_data_dir;
    ICoreWebView2Environment* webview_env = nullptr;
    ICoreWebView2Controller* webview_ctrl = nullptr;
    ICoreWebView2* webview = nullptr;
    Microsoft::WRL::ComPtr<ITaskbarList3> taskbar_list;
};

struct BackendReadyPayload {
    uint64_t generation = 0;
    std::string url;
    uint16_t port = 0;
};

struct BackendHealthPayload {
    uint64_t generation = 0;
    bool healthy = false;
};

inline AppState* g_app = nullptr;
inline bool g_native_first_paint_recorded = false;

}  // namespace fwmigrate::launcher
