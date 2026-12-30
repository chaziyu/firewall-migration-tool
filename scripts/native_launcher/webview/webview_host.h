#pragma once

#include "../app_context.h"

#include <windows.h>

#include <string>

namespace fwmigrate::launcher {

inline constexpr UINT_PTR kWebViewMemoryPolicyTimerId = 41004;

std::string MakeTempUserDataDirPath();
bool IsBackendUrl(const AppState& app, const wchar_t* uri);
HRESULT ConfigureDesktopRequests(AppState& app);
void TryNavigateWhenReady(AppState& app);
void RefreshBridgeBackendGeneration(AppState& app);
void ResizeWebViewToClient(AppState& app);
void SetWebViewDefaultBackgroundColor(AppState& app);
void SetWebViewZoomPercent(AppState& app, int zoomPercent);
void SetWebViewMemoryTargetLevel(AppState& app, COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL level);
void ScheduleWebViewBackgroundMemoryTarget(AppState& app);
void CancelWebViewBackgroundMemoryTarget(AppState& app);
void ApplyWebViewSettings(ICoreWebView2* webview);
void InitializeWebView2(AppState& app);
void CompleteWebViewProfileCleanup(AppState& app, DWORD browserExitResult);

}  // namespace fwmigrate::launcher
