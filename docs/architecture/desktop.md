# Desktop Runtime Architecture

- Native Win32/WebView2 launcher (`scripts/native_launcher/`) starts the packaged local Flask server (`scripts/desktop_server.py` / `scripts/desktop_runtime/`) with loopback-only access (`WEB_MODE=local`).
- Legacy/development Python desktop host lives in `scripts/desktop_launcher.py`.
- Native C++17 updater (`scripts/native_launcher/update_helper.cpp`) verifies signed release manifests using RSA-3072 public keys (`scripts/release/`).
- Packaging builds:
  - Standard PyInstaller bundle: `Build Desktop App.bat`
  - Hybrid Nuitka + PyInstaller bundle: `Build Desktop App (Nuitka).bat` (+ `scripts/build/build_nuitka_modules.py`)
  - Windows installer: `scripts/installer/FirewallMigrationTool.iss`
- Startup benchmark and trace utilities live in `scripts/benchmarks/benchmark_desktop_startup.py` and `scripts/startup_trace.py`.
