#include "updater_window.h"

#include "transaction.h"

#include <shellapi.h>
#include <uxtheme.h>

#include <algorithm>
#include <cmath>
#include <string>

namespace fwmigrate::updater {

namespace {

struct ThemeColors {
    COLORREF surface;
    COLORREF surfaceMuted;
    COLORREF textHeading;
    COLORREF textMain;
    COLORREF textMuted;
    COLORREF primary;
    COLORREF danger;
    COLORREF line;
};

ThemeColors GetThemeColors(bool dark) {
    if (dark) {
        return {
            RGB(0x0F, 0x17, 0x2A), // --surface (#0f172a)
            RGB(0x1E, 0x29, 0x3B), // --surface-muted (#1e293b)
            RGB(0xF8, 0xFA, 0xFC), // --text-heading (#f8fafc)
            RGB(0xE2, 0xE8, 0xF0), // --text-main (#e2e8f0)
            RGB(0x94, 0xA3, 0xB8), // --text-muted (#94a3b8)
            RGB(0x3B, 0x82, 0xF6), // --color-primary (#3b82f6)
            RGB(0xEF, 0x44, 0x44), // --danger (#ef4444)
            RGB(0x33, 0x41, 0x55), // --line-divider (#334155)
        };
    }
    return {
        RGB(0xFF, 0xFF, 0xFF), // --surface (#ffffff)
        RGB(0xF1, 0xF5, 0xF9), // --surface-muted (#f1f5f9)
        RGB(0x0F, 0x17, 0x2A), // --text-heading (#0f172a)
        RGB(0x1E, 0x29, 0x3B), // --text-main (#1e293b)
        RGB(0x64, 0x74, 0x8B), // --text-muted (#64748b)
        RGB(0x25, 0x63, 0xEB), // --color-primary (#2563eb)
        RGB(0xDC, 0x26, 0x26), // --danger (#dc2626)
        RGB(0xE2, 0xE8, 0xF0), // subtle track border (#e2e8f0)
    };
}

bool IsSystemDarkMode() {
    DWORD value = 1;
    DWORD size = sizeof(value);
    if (RegGetValueW(
            HKEY_CURRENT_USER,
            L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
            L"AppsUseLightTheme",
            RRF_RT_REG_DWORD,
            nullptr,
            &value,
            &size) == ERROR_SUCCESS) {
        return value == 0;
    }
    return false;
}

void ApplyDwmDarkMode(HWND hwnd, bool useDark) {
    HMODULE dwmapi = LoadLibraryW(L"dwmapi.dll");
    if (!dwmapi) return;
    using DwmSetWindowAttributeFn = HRESULT(WINAPI*)(HWND, DWORD, LPCVOID, DWORD);
    auto set_attr = reinterpret_cast<DwmSetWindowAttributeFn>(
        GetProcAddress(dwmapi, "DwmSetWindowAttribute"));
    if (set_attr) {
        BOOL dark = useDark ? TRUE : FALSE;
        constexpr DWORD kDwmwaUseImmersiveDarkMode = 20;
        constexpr DWORD kDwmwaUseImmersiveDarkModeBefore20H1 = 19;
        if (FAILED(set_attr(hwnd, kDwmwaUseImmersiveDarkMode, &dark, sizeof(dark)))) {
            set_attr(hwnd, kDwmwaUseImmersiveDarkModeBefore20H1, &dark, sizeof(dark));
        }
    }
    FreeLibrary(dwmapi);
}

int ScaleDpi(int value, UINT dpi) {
    return MulDiv(value, static_cast<int>(dpi ? dpi : 96), 96);
}

void ReleaseIcon(HICON& icon) {
    if (icon) { DestroyIcon(icon); icon = nullptr; }
}

void RebuildIcons(HWND hwnd, UINT dpi) {
    const HINSTANCE instance = GetModuleHandleW(nullptr);
    const auto load = [instance](int width, int height) {
        return reinterpret_cast<HICON>(LoadImageW(instance, MAKEINTRESOURCEW(1),
            IMAGE_ICON, width, height, LR_DEFAULTCOLOR));
    };
    HICON large = load(GetSystemMetricsForDpi(SM_CXICON, dpi), GetSystemMetricsForDpi(SM_CYICON, dpi));
    HICON small = load(GetSystemMetricsForDpi(SM_CXSMICON, dpi), GetSystemMetricsForDpi(SM_CYSMICON, dpi));
    HICON brand = load(ScaleDpi(32, dpi), ScaleDpi(32, dpi));
    // Remove the previous handles from the window before freeing them.
    SendMessageW(hwnd, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(large));
    SendMessageW(hwnd, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(small));
    ReleaseIcon(g_state.window_icon);
    ReleaseIcon(g_state.small_icon);
    ReleaseIcon(g_state.brand_icon);
    g_state.window_icon = large;
    g_state.small_icon = small;
    g_state.brand_icon = brand;
}

void RebuildFontsAndBrushes(HWND hwnd, UINT dpi) {
    g_state.window_dpi = dpi ? dpi : 96;
    if (g_state.font_heading) { DeleteObject(g_state.font_heading); g_state.font_heading = nullptr; }
    if (g_state.font_body) { DeleteObject(g_state.font_body); g_state.font_body = nullptr; }
    if (g_state.bg_brush) { DeleteObject(g_state.bg_brush); g_state.bg_brush = nullptr; }

    g_state.font_heading = CreateFontW(
        -MulDiv(11, static_cast<int>(g_state.window_dpi), 72), 0, 0, 0, FW_SEMIBOLD,
        FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
    g_state.font_body = CreateFontW(
        -MulDiv(10, static_cast<int>(g_state.window_dpi), 72), 0, 0, 0, FW_NORMAL,
        FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");

    const ThemeColors theme = GetThemeColors(g_state.dark_mode);
    g_state.bg_brush = CreateSolidBrush(theme.surface);
    if (g_state.log_btn) {
        SendMessageW(g_state.log_btn, WM_SETFONT, reinterpret_cast<WPARAM>(g_state.font_body), TRUE);
        SetWindowTheme(g_state.log_btn, g_state.dark_mode ? L"DarkMode_Explorer" : L"Explorer", nullptr);
    }
    if (g_state.close_btn) {
        SendMessageW(g_state.close_btn, WM_SETFONT, reinterpret_cast<WPARAM>(g_state.font_body), TRUE);
        SetWindowTheme(g_state.close_btn, g_state.dark_mode ? L"DarkMode_Explorer" : L"Explorer", nullptr);
    }
    if (hwnd) ApplyDwmDarkMode(hwnd, g_state.dark_mode);
}

RECT GetActiveWorkArea(HWND hwnd) {
    RECT workArea{0, 0, 1440, 900};
    HMONITOR mon = hwnd
        ? MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST)
        : MonitorFromPoint(POINT{0, 0}, MONITOR_DEFAULTTOPRIMARY);
    MONITORINFO mi{};
    mi.cbSize = sizeof(mi);
    if (GetMonitorInfoW(mon, &mi)) {
        workArea = mi.rcWork;
    } else {
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &workArea, 0);
    }
    return workArea;
}

std::wstring GetHeadingText() {
    if (g_state.failed) return L"Update did not complete";
    return L"Updating Firewall Tool";
}

struct UpdaterLayout {
    RECT iconRect{};
    RECT headingRect{};
    RECT versionRect{};
    RECT statusRect{};
    RECT progressRect{};
    RECT logBtnRect{};
    RECT closeBtnRect{};
    int requiredClientH = 0;
};

UpdaterLayout ComputeUpdaterLayout(HWND hwnd, int clientW, int clientH, UINT dpi) {
    UpdaterLayout layout{};
    const int padX = std::max(ScaleDpi(18, dpi), clientW / 18);
    const int padY = ScaleDpi(16, dpi);
    const int contentW = std::max(ScaleDpi(120, dpi), clientW - 2 * padX);
    const int gapSmall = ScaleDpi(6, dpi);
    const int gapMedium = ScaleDpi(14, dpi);
    const int iconSize = g_state.brand_icon ? ScaleDpi(32, dpi) : 0;
    const int iconGap = iconSize ? ScaleDpi(10, dpi) : 0;
    const int headerTextX = padX + iconSize + iconGap;
    const int headerTextW = std::max(1, contentW - iconSize - iconGap);

    std::wstring statusCopy;
    {
        std::lock_guard<std::mutex> lock(g_state.ui_mutex);
        statusCopy = g_state.status_text;
    }
    const std::wstring heading = GetHeadingText();

    HDC hdc = GetDC(hwnd);
    HGDIOBJ oldFont = nullptr;
    RECT headMeasure{0, 0, headerTextW, 0};
    if (hdc) {
        if (g_state.font_heading) oldFont = SelectObject(hdc, g_state.font_heading);
        DrawTextW(hdc, heading.c_str(), -1, &headMeasure, DT_LEFT | DT_SINGLELINE | DT_CALCRECT | DT_NOPREFIX);
        if (g_state.font_body) SelectObject(hdc, g_state.font_body);
    }
    const int headH = std::max(ScaleDpi(20, dpi), static_cast<int>(headMeasure.bottom - headMeasure.top));

    const bool showVersion = !g_state.target_version.empty();
    RECT versionMeasure{0, 0, headerTextW, 0};
    if (hdc && showVersion) {
        const std::wstring version = L"Version " + g_state.target_version;
        DrawTextW(hdc, version.c_str(), -1, &versionMeasure, DT_LEFT | DT_SINGLELINE | DT_CALCRECT | DT_NOPREFIX);
    }
    const int versionH = showVersion ? std::max(ScaleDpi(18, dpi), static_cast<int>(versionMeasure.bottom - versionMeasure.top)) : 0;
    const int versionGap = showVersion ? ScaleDpi(2, dpi) : 0;
    const int headerTextH = headH + versionGap + versionH;
    const int headerH = std::max(iconSize, headerTextH);

    RECT statusMeasure{0, 0, contentW, 0};
    if (hdc && !statusCopy.empty()) {
        DrawTextW(hdc, statusCopy.c_str(), -1, &statusMeasure, DT_LEFT | DT_WORDBREAK | DT_CALCRECT | DT_NOPREFIX);
    }
    if (hdc) {
        if (oldFont) SelectObject(hdc, oldFont);
        ReleaseDC(hwnd, hdc);
    }
    const int statusH = std::max(ScaleDpi(18, dpi), static_cast<int>(statusMeasure.bottom - statusMeasure.top));

    int y = padY;
    const int iconY = y + (headerH - iconSize) / 2;
    layout.iconRect = {padX, iconY, padX + iconSize, iconY + iconSize};
    const int textY = y + (headerH - headerTextH) / 2;
    layout.headingRect = {headerTextX, textY, padX + contentW, textY + headH};
    layout.versionRect = {headerTextX, textY + headH + versionGap, padX + contentW, textY + headerTextH};
    y += headerH + gapSmall;

    layout.statusRect = {padX, y, padX + contentW, y + statusH};
    y += statusH + gapMedium;

    const int trackH = std::max(ScaleDpi(6, dpi), clientH / 22);
    layout.progressRect = {padX, y, padX + contentW, y + trackH};

    if (g_state.failed) {
        const int btnH = ScaleDpi(30, dpi);
        const int logBtnW = std::min(contentW / 2, ScaleDpi(136, dpi));
        const int closeBtnW = std::min(contentW / 3, ScaleDpi(88, dpi));
        const int btnGap = ScaleDpi(8, dpi);
        const int btnY = y + ScaleDpi(4, dpi);
        layout.logBtnRect = {padX, btnY, padX + logBtnW, btnY + btnH};
        layout.closeBtnRect = {padX + logBtnW + btnGap, btnY, padX + logBtnW + btnGap + closeBtnW, btnY + btnH};
        layout.requiredClientH = btnY + btnH + padY;
    } else {
        layout.requiredClientH = y + trackH + padY;
    }
    return layout;
}

void LayoutUpdaterWindow(HWND hwnd, bool resizeIfNeeded) {
    RECT client{};
    GetClientRect(hwnd, &client);
    const int clientW = std::max(1, static_cast<int>(client.right - client.left));
    const int clientH = std::max(1, static_cast<int>(client.bottom - client.top));
    UpdaterLayout layout = ComputeUpdaterLayout(hwnd, clientW, clientH, g_state.window_dpi);

    if (resizeIfNeeded && layout.requiredClientH > clientH) {
        RECT newWin{};
        ComputeRelativeWindowRect(hwnd, g_state.window_dpi, layout.requiredClientH, newWin, true);
        SetWindowPos(hwnd, nullptr, newWin.left, newWin.top,
            newWin.right - newWin.left, newWin.bottom - newWin.top,
            SWP_NOZORDER | SWP_NOACTIVATE);
        GetClientRect(hwnd, &client);
        layout = ComputeUpdaterLayout(
            hwnd,
            std::max(1, static_cast<int>(client.right - client.left)),
            std::max(1, static_cast<int>(client.bottom - client.top)),
            g_state.window_dpi);
    }

    if (g_state.log_btn) {
        SetWindowPos(g_state.log_btn, nullptr,
            layout.logBtnRect.left, layout.logBtnRect.top,
            layout.logBtnRect.right - layout.logBtnRect.left,
            layout.logBtnRect.bottom - layout.logBtnRect.top,
            SWP_NOZORDER | SWP_NOACTIVATE);
        ShowWindow(g_state.log_btn, g_state.failed ? SW_SHOW : SW_HIDE);
    }
    if (g_state.close_btn) {
        SetWindowPos(g_state.close_btn, nullptr,
            layout.closeBtnRect.left, layout.closeBtnRect.top,
            layout.closeBtnRect.right - layout.closeBtnRect.left,
            layout.closeBtnRect.bottom - layout.closeBtnRect.top,
            SWP_NOZORDER | SWP_NOACTIVATE);
        ShowWindow(g_state.close_btn, g_state.failed ? SW_SHOW : SW_HIDE);
    }
    InvalidateRect(hwnd, nullptr, FALSE);
}

void PaintUpdaterWindow(HWND hwnd) {
    PAINTSTRUCT ps{};
    HDC hdc = BeginPaint(hwnd, &ps);
    RECT client{};
    GetClientRect(hwnd, &client);
    const int clientW = std::max(1, static_cast<int>(client.right - client.left));
    const int clientH = std::max(1, static_cast<int>(client.bottom - client.top));

    HDC memDc = CreateCompatibleDC(hdc);
    HBITMAP memBmp = CreateCompatibleBitmap(hdc, clientW, clientH);
    HGDIOBJ oldBmp = memDc ? SelectObject(memDc, memBmp) : nullptr;
    HDC drawDc = memDc ? memDc : hdc;

    const ThemeColors theme = GetThemeColors(g_state.dark_mode);
    HBRUSH bg = CreateSolidBrush(theme.surface);
    FillRect(drawDc, &client, bg);
    DeleteObject(bg);

    const UpdaterLayout layout = ComputeUpdaterLayout(hwnd, clientW, clientH, g_state.window_dpi);
    SetBkMode(drawDc, TRANSPARENT);
    if (g_state.brand_icon) {
        const RECT& ir = layout.iconRect;
        DrawIconEx(drawDc, ir.left, ir.top, g_state.brand_icon,
            ir.right - ir.left, ir.bottom - ir.top, 0, nullptr, DI_NORMAL);
    }

    HGDIOBJ oldFont = nullptr;
    if (g_state.font_heading) oldFont = SelectObject(drawDc, g_state.font_heading);
    SetTextColor(drawDc, g_state.failed ? theme.danger : theme.textHeading);
    const std::wstring heading = GetHeadingText();
    RECT headRect = layout.headingRect;
    DrawTextW(drawDc, heading.c_str(), -1, &headRect, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

    std::wstring statusCopy;
    {
        std::lock_guard<std::mutex> lock(g_state.ui_mutex);
        statusCopy = g_state.status_text;
    }
    if (g_state.font_body) SelectObject(drawDc, g_state.font_body);
    if (!g_state.target_version.empty()) {
        SetTextColor(drawDc, theme.textMuted);
        const std::wstring version = L"Version " + g_state.target_version;
        RECT versionRect = layout.versionRect;
        DrawTextW(drawDc, version.c_str(), -1, &versionRect, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    }
    SetTextColor(drawDc, g_state.failed ? theme.textMain : theme.textMuted);
    RECT statusRect = layout.statusRect;
    DrawTextW(drawDc, statusCopy.c_str(), -1, &statusRect, DT_LEFT | DT_TOP | DT_WORDBREAK | DT_NOPREFIX);

    if (!g_state.failed) {
        const RECT& tr = layout.progressRect;
        const int radius = static_cast<int>(tr.bottom - tr.top);
        HBRUSH trackBrush = CreateSolidBrush(theme.surfaceMuted);
        HPEN trackPen = CreatePen(PS_SOLID, 1, theme.line);
        HGDIOBJ oldBrush = SelectObject(drawDc, trackBrush);
        HGDIOBJ oldPen = SelectObject(drawDc, trackPen);
        RoundRect(drawDc, tr.left, tr.top, tr.right, tr.bottom, radius, radius);

        const int trackW = std::max(1, static_cast<int>(tr.right - tr.left));
        const int pillW = std::max(ScaleDpi(48, g_state.window_dpi), (trackW * 30) / 100);
        const float eased = 0.5f - 0.5f * std::cos(g_state.progress_phase * 3.14159265f);
        const int travel = std::max(0, trackW - pillW);
        const int pillLeft = tr.left + static_cast<int>(eased * static_cast<float>(travel));

        HBRUSH pillBrush = CreateSolidBrush(theme.primary);
        HPEN pillPen = CreatePen(PS_SOLID, 1, theme.primary);
        SelectObject(drawDc, pillBrush);
        SelectObject(drawDc, pillPen);
        RoundRect(drawDc, pillLeft, tr.top, pillLeft + pillW, tr.bottom, radius, radius);

        SelectObject(drawDc, oldBrush);
        SelectObject(drawDc, oldPen);
        DeleteObject(pillBrush);
        DeleteObject(pillPen);
        DeleteObject(trackBrush);
        DeleteObject(trackPen);
    }

    if (oldFont) SelectObject(drawDc, oldFont);
    if (memDc) {
        BitBlt(hdc, 0, 0, clientW, clientH, memDc, 0, 0, SRCCOPY);
        SelectObject(memDc, oldBmp);
        DeleteObject(memBmp);
        DeleteDC(memDc);
    }
    EndPaint(hwnd, &ps);
}

}  // namespace

void SetStatusText(const wchar_t* message) {
    {
        std::lock_guard<std::mutex> lock(g_state.ui_mutex);
        g_state.status_text = message ? message : L"";
    }
    if (g_state.window) PostMessageW(g_state.window, WM_APP_UI_UPDATE, 0, 0);
}

void ShowFailure(const wchar_t* message, DWORD setupExitCode) {
    WriteTransactionState(g_state.failure_state, setupExitCode);
    g_state.can_close = true;
    g_state.failed = true;
    SetStatusText(message);
}

void ComputeRelativeWindowRect(HWND hwnd, UINT dpi, int minClientH, RECT& outWinRect, bool recenter) {
    const RECT workArea = GetActiveWorkArea(hwnd);
    const int workW = std::max(1, static_cast<int>(workArea.right - workArea.left));
    const int workH = std::max(1, static_cast<int>(workArea.bottom - workArea.top));

    const int clientW = std::min(
        static_cast<int>(workW * 0.90),
        std::clamp(static_cast<int>(workW * 0.28), ScaleDpi(380, dpi), ScaleDpi(520, dpi)));
    const int baseClientH = std::clamp(
        static_cast<int>(workH * 0.16), ScaleDpi(144, dpi), ScaleDpi(176, dpi));
    const int clientH = std::min(
        static_cast<int>(workH * 0.85),
        std::max(baseClientH, minClientH));

    RECT winRect{0, 0, clientW, clientH};
    constexpr DWORD kStyle = WS_CAPTION | WS_SYSMENU;
    constexpr DWORD kExStyle = WS_EX_TOPMOST;
    if (!AdjustWindowRectExForDpi(&winRect, kStyle, FALSE, kExStyle, dpi)) {
        AdjustWindowRectEx(&winRect, kStyle, FALSE, kExStyle);
    }
    const int winW = std::min(workW, static_cast<int>(winRect.right - winRect.left));
    const int winH = std::min(workH, static_cast<int>(winRect.bottom - winRect.top));

    if (recenter || !hwnd) {
        const int posX = workArea.left + std::max(0, (workW - winW) / 2);
        const int posY = workArea.top + std::max(0, (workH - winH) / 2);
        outWinRect = {posX, posY, posX + winW, posY + winH};
    } else {
        RECT cur{};
        GetWindowRect(hwnd, &cur);
        const int posX = std::clamp(static_cast<int>(cur.left), static_cast<int>(workArea.left), static_cast<int>(workArea.right - winW));
        const int posY = std::clamp(static_cast<int>(cur.top), static_cast<int>(workArea.top), static_cast<int>(workArea.bottom - winH));
        outWinRect = {posX, posY, posX + winW, posY + winH};
    }
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_CREATE) {
        g_state.dark_mode = IsSystemDarkMode();
        g_state.window_dpi = GetDpiForWindow(hwnd);
        if (!g_state.window_dpi) g_state.window_dpi = 96;
        g_state.log_btn = CreateWindowW(L"BUTTON", L"View setup log", WS_CHILD | BS_PUSHBUTTON,
            0, 0, 0, 0, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kLogButtonId)), nullptr, nullptr);
        g_state.close_btn = CreateWindowW(L"BUTTON", L"Close", WS_CHILD | BS_PUSHBUTTON,
            0, 0, 0, 0, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kCloseButtonId)), nullptr, nullptr);
        RebuildFontsAndBrushes(hwnd, g_state.window_dpi);
        RebuildIcons(hwnd, g_state.window_dpi);
        ShowWindow(g_state.log_btn, SW_HIDE);
        ShowWindow(g_state.close_btn, SW_HIDE);
        LayoutUpdaterWindow(hwnd, false);
        SetTimer(hwnd, kProgressTimerId, 20, nullptr);
        return 0;
    }
    if (msg == WM_TIMER && wp == kProgressTimerId) {
        if (!g_state.failed) {
            g_state.progress_phase += 0.028f;
            if (g_state.progress_phase >= 2.0f) g_state.progress_phase -= 2.0f;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    if (msg == WM_APP_UI_UPDATE) {
        if (g_state.failed) KillTimer(hwnd, kProgressTimerId);
        LayoutUpdaterWindow(hwnd, true);
        return 0;
    }
    if (msg == WM_DPICHANGED) {
        const UINT newDpi = HIWORD(wp);
        RebuildFontsAndBrushes(hwnd, newDpi);
        RebuildIcons(hwnd, g_state.window_dpi);
        const RECT* suggested = reinterpret_cast<const RECT*>(lp);
        if (suggested) {
            SetWindowPos(hwnd, nullptr, suggested->left, suggested->top,
                suggested->right - suggested->left, suggested->bottom - suggested->top,
                SWP_NOZORDER | SWP_NOACTIVATE);
        }
        LayoutUpdaterWindow(hwnd, true);
        return 0;
    }
    if (msg == WM_SETTINGCHANGE) {
        const bool nextDark = IsSystemDarkMode();
        if (nextDark != g_state.dark_mode) {
            g_state.dark_mode = nextDark;
            RebuildFontsAndBrushes(hwnd, g_state.window_dpi);
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    if (msg == WM_SIZE) {
        LayoutUpdaterWindow(hwnd, false);
        return 0;
    }
    if (msg == WM_ERASEBKGND) {
        return 1;
    }
    if (msg == WM_PAINT) {
        PaintUpdaterWindow(hwnd);
        return 0;
    }
    if (msg == WM_COMMAND && LOWORD(wp) == kLogButtonId) {
        ShellExecuteW(hwnd, L"open", g_state.log_path.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        return 0;
    }
    if (msg == WM_COMMAND && LOWORD(wp) == kCloseButtonId) {
        PostMessageW(hwnd, WM_CLOSE, 0, 0);
        return 0;
    }
    if (msg == WM_CLOSE) { if (g_state.can_close) DestroyWindow(hwnd); return 0; }
    if (msg == WM_DESTROY) {
        KillTimer(hwnd, kProgressTimerId);
        SendMessageW(hwnd, WM_SETICON, ICON_BIG, 0);
        SendMessageW(hwnd, WM_SETICON, ICON_SMALL, 0);
        ReleaseIcon(g_state.window_icon);
        ReleaseIcon(g_state.small_icon);
        ReleaseIcon(g_state.brand_icon);
        if (g_state.font_heading) { DeleteObject(g_state.font_heading); g_state.font_heading = nullptr; }
        if (g_state.font_body) { DeleteObject(g_state.font_body); g_state.font_body = nullptr; }
        if (g_state.bg_brush) { DeleteObject(g_state.bg_brush); g_state.bg_brush = nullptr; }
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

}  // namespace fwmigrate::updater
