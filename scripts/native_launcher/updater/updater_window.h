#pragma once

#include "updater_context.h"

#include <windows.h>

namespace fwmigrate::updater {

void SetStatusText(const wchar_t* message);
void ShowFailure(const wchar_t* message, DWORD setupExitCode = 0);
void ComputeRelativeWindowRect(HWND hwnd, UINT dpi, int minClientH, RECT& outWinRect, bool recenter);
LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp);

}  // namespace fwmigrate::updater
