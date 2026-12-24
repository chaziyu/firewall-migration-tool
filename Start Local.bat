@echo off
setlocal EnableExtensions
cd /d "%~dp0"

set "PYTHON=%~dp0.venv\Scripts\python.exe"
set "UV_PYTHON_INSTALL_DIR=%~dp0.python"
set "TOOLS_DIR=%~dp0.tools"
set "UV_BIN="

if exist "%PYTHON%" (
    "%PYTHON%" -c "import sys, fwmigrate; assert sys.version_info >= (3, 14)" >nul 2>&1
    if not errorlevel 1 goto :python_ready
    echo Existing .venv is incompatible or incomplete. Rebuilding with Python 3.14...
    rmdir /s /q "%~dp0.venv"
)

where uv >nul 2>&1
if not errorlevel 1 (
    set "UV_BIN=uv"
    goto :have_uv
)

if exist "%TOOLS_DIR%\uv.exe" (
    set "UV_BIN=%TOOLS_DIR%\uv.exe"
    goto :have_uv
)

echo Bootstrapping isolated uv into .tools\ ...
if not exist "%TOOLS_DIR%" mkdir "%TOOLS_DIR%"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$env:UV_INSTALL_DIR='%TOOLS_DIR%'; $env:UV_NO_MODIFY_PATH='1'; irm https://astral.sh/uv/install.ps1 | iex"
if errorlevel 1 (
    echo Failed to download uv. Install Python 3.14 or uv manually, then retry.
    goto :failed
)
if not exist "%TOOLS_DIR%\uv.exe" (
    echo uv.exe was not found in .tools\ after installation.
    goto :failed
)
set "UV_BIN=%TOOLS_DIR%\uv.exe"

:have_uv
echo Ensuring isolated Python 3.14 runtime in .python\ ...
"%UV_BIN%" python install 3.14
if errorlevel 1 goto :failed

echo Creating .venv with Python 3.14...
"%UV_BIN%" venv .venv --python 3.14 --seed
if errorlevel 1 goto :failed

echo Installing backend dependencies into .venv...
"%UV_BIN%" pip install --python "%PYTHON%" -e ".[collection]"
if errorlevel 1 goto :failed

:python_ready

echo Checking optional native extensions...
"%PYTHON%" -c "import fwmigrate.source_reporting.fast_xlsx, fwmigrate.vendors.fortigate.parser; from fwmigrate.native_runtime import native_status; print(native_status())"
if errorlevel 1 goto :failed

if exist "src\frontend\dist\index.html" goto :frontend_ready

where node >nul 2>&1
if errorlevel 1 (
    echo Frontend build ^(src\frontend\dist\index.html^) is missing and Node.js was not found.
    echo Install Node.js or provide a prebuilt src\frontend\dist folder, then run this file again.
    goto :failed
)
where npm >nul 2>&1
if errorlevel 1 (
    echo Frontend build ^(src\frontend\dist\index.html^) is missing and npm was not found.
    goto :failed
)

if not exist "src\frontend\node_modules\.bin\vite.cmd" (
    echo Synchronizing frontend dependencies from the lockfile...
    call npm --prefix src\frontend ci --prefer-offline
    if errorlevel 1 goto :failed
    if not exist "src\frontend\node_modules\.bin\vite.cmd" (
        echo Frontend dependencies failed to install completely ^(vite.cmd missing^).
        echo Try: rmdir /s /q src\frontend\node_modules ^&^& npm cache clean --force ^&^& npm --prefix src\frontend ci
        goto :failed
    )
)

echo Building frontend production bundle...
call npm --prefix src\frontend run build
if errorlevel 1 goto :failed
if not exist "src\frontend\dist\index.html" (
    echo Frontend build did not produce src\frontend\dist\index.html.
    goto :failed
)

:frontend_ready
echo Starting Firewall Migration Tool on http://127.0.0.1:5000/
echo Press Ctrl+C in this window to stop the server.
start "" /b powershell -NoProfile -WindowStyle Hidden -Command "$deadline = (Get-Date).AddSeconds(30); while ((Get-Date) -lt $deadline) { try { $c = [System.Net.Sockets.TcpClient]::new('127.0.0.1', 5000); $c.Close(); Start-Process 'http://127.0.0.1:5000/'; exit 0 } catch { Start-Sleep -Milliseconds 100 } }"
"%PYTHON%" -m fwmigrate.main serve --host 127.0.0.1 --port 5000
if errorlevel 1 goto :failed
exit /b 0

:failed
echo Local startup failed.
echo If dependencies are missing, run:
echo   .venv\Scripts\python.exe -m pip install -e ".[collection]"
pause
exit /b 1
