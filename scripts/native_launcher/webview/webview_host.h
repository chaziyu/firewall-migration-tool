#pragma once

#include "../app_context.h"

#include <windows.h>

#include <string>

namespace fwmigrate::launcher {

std::string MakeTempUserDataDirPath();
bool IsBackendUrl(const AppState& app, const wchar_t* uri);
HRESULT ConfigureDesktopRequests(AppState& app);
void TryNavigateWhenReady(AppState& app);
void RefreshBridgeBackendGeneration(AppState& app);
void ResizeWebViewToClient(AppState& app);
void ApplyWebViewSettings(ICoreWebView2* webview);
void InitializeWebView2(AppState& app);
void CompleteWebViewProfileCleanup(AppState& app, DWORD browserExitResult);

}  // namespace fwmigrate::launcher
