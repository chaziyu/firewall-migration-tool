@echo off
setlocal EnableExtensions DisableDelayedExpansion
cd /d "%~dp0..\.."
set "PYTHON=%CD%\.venv\Scripts\python.exe"
set "UV_PYTHON_INSTALL_DIR=%CD%\.python"
set "TOOLS_DIR=%CD%\.tools"
set "STATE=%CD%\.venv\web-runtime.fingerprint"
set "UV_BIN="

if not exist "%PYTHON%" goto :bootstrap
"%PYTHON%" -c "import sys; assert sys.version_info[:2] == (3, 14)" >nul 2>&1
if errorlevel 1 (
    echo Existing .venv is not Python 3.14. Rename or remove it manually and retry.
    exit /b 1
)
"%PYTHON%" scripts\build\desktop_build_state.py web-runtime-check --state "%STATE%" >nul 2>&1
if not errorlevel 1 (
    echo [Runtime] Up to date.
    exit /b 0
)

:bootstrap
if exist "%TOOLS_DIR%\uv.exe" (
    set "UV_BIN=%TOOLS_DIR%\uv.exe"
    goto :have_uv
)
where uv.exe >nul 2>&1
if not errorlevel 1 (
    set "UV_BIN=uv.exe"
    goto :have_uv
)
echo [Runtime] Installing isolated uv...
if not exist "%TOOLS_DIR%" mkdir "%TOOLS_DIR%"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; $env:UV_INSTALL_DIR=$env:TOOLS_DIR; $env:UV_NO_MODIFY_PATH='1'; irm https://astral.sh/uv/install.ps1 | iex"
if errorlevel 1 exit /b 1
if not exist "%TOOLS_DIR%\uv.exe" exit /b 1
set "UV_BIN=%TOOLS_DIR%\uv.exe"

:have_uv
if exist "%PYTHON%" goto :install_dependencies
echo [Runtime] Creating Python 3.14 environment...
"%UV_BIN%" python install 3.14
if errorlevel 1 exit /b 1
"%UV_BIN%" venv .venv --python 3.14 --seed
if errorlevel 1 exit /b 1

:install_dependencies
echo [Runtime] Synchronizing web dependencies...
"%UV_BIN%" pip install --python "%PYTHON%" -e ".[collection,desktop]"
if errorlevel 1 exit /b 1
"%PYTHON%" scripts\build\desktop_build_state.py web-runtime-write --state "%STATE%"
if errorlevel 1 exit /b 1
exit /b 0
