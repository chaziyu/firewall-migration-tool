#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>

#include <atomic>
#include <mutex>
#include <string>

#ifndef FWMIGRATE_TRUSTED_PUBLISHER_SHA1
#define FWMIGRATE_TRUSTED_PUBLISHER_SHA1 0
#endif
#define FWMIGRATE_STRINGIFY_VALUE(value) #value
#define FWMIGRATE_STRINGIFY(value) FWMIGRATE_STRINGIFY_VALUE(value)

namespace fwmigrate::updater {

#ifdef FWMIGRATE_ACCEPTANCE_BUILD
inline constexpr wchar_t kAppDataFolder[] = L"FirewallMigrationToolAcceptance";
inline constexpr wchar_t kUninstallSubkey[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{2D73103D-8AB9-4D7A-95E4-2FE3C069A8F1}_is1";
inline constexpr wchar_t kUpdateMutexName[] = L"Local\\FirewallMigrationTool_Acceptance_UpdateInProgress";
inline constexpr wchar_t kUpdaterWindowClass[] = L"FirewallMigrationToolAcceptanceUpdater";
inline constexpr wchar_t kRenderEventPrefix[] = L"Local\\FirewallMigrationToolAcceptanceRender_";
#else
inline constexpr wchar_t kAppDataFolder[] = L"FirewallMigrationTool";
inline constexpr wchar_t kUninstallSubkey[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{8F6A2E54-9C1D-4E7A-B3C2-5A4D7E9F1B02}_is1";
inline constexpr wchar_t kUpdateMutexName[] = L"Local\\FirewallMigrationTool_UpdateInProgress";
inline constexpr wchar_t kUpdaterWindowClass[] = L"FirewallMigrationToolUpdater";
inline constexpr wchar_t kRenderEventPrefix[] = L"Local\\FirewallMigrationToolRender_";
#endif

inline constexpr UINT WM_APP_UI_UPDATE = WM_APP + 1;
inline constexpr UINT_PTR kProgressTimerId = 1;
inline constexpr int kLogButtonId = 1;
inline constexpr int kCloseButtonId = 2;

struct UpdaterState {
    HWND window = nullptr;
    HWND log_btn = nullptr;
    HWND close_btn = nullptr;
    // Owned per-window icons; rebuilt on DPI changes, not on paint.
    HICON window_icon = nullptr;
    HICON small_icon = nullptr;
    HICON brand_icon = nullptr;
    HFONT font_heading = nullptr;
    HFONT font_body = nullptr;
    HBRUSH bg_brush = nullptr;
    UINT window_dpi = 96;
    bool dark_mode = false;
    float progress_phase = 0.0f;
    std::mutex ui_mutex;
    std::wstring status_text = L"Closing Firewall Migration Tool…";
    std::atomic<bool> can_close{false};
    std::atomic<bool> failed{false};
    std::wstring log_path;
    std::wstring setup_path;
    std::wstring attempt_dir;
    std::wstring attempt_id;
    std::wstring ready_event;
    std::wstring target_version;
    HANDLE update_mutex = nullptr;
    DWORD launcher_pid = 0;
    DWORD backend_pid = 0;
    std::wstring requested_install_dir;
    std::wstring update_stage = L"startup";
    bool recovery_mode = false;
    bool rollback_recovery_mode = false;
    std::wstring failure_state = L"failed";
};

inline UpdaterState g_state;

}  // namespace fwmigrate::updater
