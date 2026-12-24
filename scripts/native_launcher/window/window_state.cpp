#include "window_state.h"

#include "../utilities/json.h"
#include "../utilities/paths.h"

#include <string>

namespace fwmigrate::launcher {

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
