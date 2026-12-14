#pragma once

#include "../app_context.h"
#include "../tasks/task_manager.h"

#include <windows.h>

namespace fwmigrate::launcher {

void ApplyDwmDarkMode(HWND hwnd, bool darkMode);
void ApplyMainWindowTheme(AppState& app, bool darkMode, bool preferenceExplicit);
bool IsSystemDarkMode();
void AddTrayIcon(AppState& app);
void RemoveTrayIcon(AppState& app);
void UpdateTaskbarProgress(AppState& app);
void NotifyNativeTask(AppState& app, const NativeTaskEvent& event);
bool ShowAndFocusMainWindow(AppState& app);
bool IsCurrentLauncherWindow(HWND hwnd);
bool TryActivatePrimaryWindow();
void HideToTrayAndReset(AppState& app);
void ShowTrayContextMenu(AppState& app);
LRESULT CALLBACK MainWndProc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam);

}  // namespace fwmigrate::launcher
