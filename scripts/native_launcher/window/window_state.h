#pragma once

namespace fwmigrate::launcher {

struct WindowState {
    bool maximized = false;
    int width = 1200;
    int height = 760;
    bool has_saved_size = false;
};

struct InitialWindowGeometry {
    int logical_width;
    int logical_height;
    int x;
    int y;
    int width;
    int height;
};

InitialWindowGeometry ComputeInitialWindowGeometry(
    const WindowState& state, int left, int top, int right, int bottom, unsigned int dpi);

WindowState LoadWindowState();
void SaveWindowState(const WindowState& ws);

}  // namespace fwmigrate::launcher
