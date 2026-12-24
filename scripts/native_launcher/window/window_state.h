#pragma once

namespace fwmigrate::launcher {

struct WindowState {
    bool maximized = false;
    int width = 1200;
    int height = 760;
    bool has_saved_size = false;
};

WindowState LoadWindowState();
void SaveWindowState(const WindowState& ws);

}  // namespace fwmigrate::launcher
