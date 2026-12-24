#include "window_state.h"

#include "../utilities/json.h"
#include "../utilities/paths.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <algorithm>
#include <string>

namespace fwmigrate::launcher {

InitialWindowGeometry ComputeInitialWindowGeometry(
    const WindowState& state, int left, int top, int right, int bottom, unsigned int dpi) {
    if (!dpi) dpi = 96;
    int workW = std::max(1, right - left);
    int workH = std::max(1, bottom - top);
    int maxLogicalW = std::max(1, MulDiv(workW, 96, static_cast<int>(dpi)));
    int maxLogicalH = std::max(1, MulDiv(workH, 96, static_cast<int>(dpi)));
    int logicalW = state.has_saved_size
        ? std::clamp(state.width, std::min(800, maxLogicalW), maxLogicalW)
        : std::max(1, std::min(1440, static_cast<int>(maxLogicalW * 0.88)));
    int logicalH = state.has_saved_size
        ? std::clamp(state.height, std::min(600, maxLogicalH), maxLogicalH)
        : std::max(1, std::min(900, static_cast<int>(maxLogicalH * 0.85)));
    int physW = std::min(workW, MulDiv(logicalW, static_cast<int>(dpi), 96));
    int physH = std::min(workH, MulDiv(logicalH, static_cast<int>(dpi), 96));
    return {logicalW, logicalH, left + std::max(0, (workW - physW) / 2),
        top + std::max(0, (workH - physH) / 2), physW, physH};
}

WindowState LoadWindowState() {
    WindowState ws;
    std::string text;
    if (!ReadTextFileUtf8(GetAppDataDir() / L"window_state.json", text)) return ws;
    JsonValue root;
    if (!JsonParser(text).Parse(root) || root.type != JsonValue::Type::Object) return ws;
    ws.maximized = root.GetBool("maximized", false);
    int64_t w = root.GetInt("width", 0);
    int64_t h = root.GetInt("height", 0);
    if (w > 0 && h > 0 && w <= 16384 && h <= 16384) {
        ws.width = static_cast<int>(w);
        ws.height = static_cast<int>(h);
        ws.has_saved_size = true;
    }
    return ws;
}

void SaveWindowState(const WindowState& ws) {
    JsonValue root = JsonValue::MakeObject();
    root.obj_val["maximized"] = JsonValue::MakeBool(ws.maximized);
    root.obj_val["width"] = JsonValue::MakeInt(ws.width);
    root.obj_val["height"] = JsonValue::MakeInt(ws.height);
    WriteTextFileUtf8(GetAppDataDir() / L"window_state.json", JsonSerialize(root, 2) + "\n");
}

}  // namespace fwmigrate::launcher
