@echo off
setlocal EnableExtensions DisableDelayedExpansion
cd /d "%~dp0..\.."
set "PYTHON=%CD%\.venv\Scripts\python.exe"
set "TOOLS_DIR=%CD%\.tools"
set "STATE=%CD%\src\frontend\dist\.web-build.fingerprint"
set "DEPS_STATE=%CD%\src\frontend\node_modules\.web-dependencies.fingerprint"

if /i "%~1"=="--static-test" goto :node_setup
if /i "%~1"=="--static-build" goto :rebuild
if /i "%~1"=="--static" goto :rebuild
if /i "%~1"=="--rebuild" goto :rebuild
"%PYTHON%" scripts\build\desktop_build_state.py web-check --state "%STATE%" >nul 2>&1
if not errorlevel 1 (
    echo [Frontend] Up to date. Skipping Node and npm.
    exit /b 0
)

:rebuild
if exist "%STATE%" del /q "%STATE%"
echo [Frontend] Building updated production assets...
:node_setup
set "NODE_VERSION=24.22.1"
if exist ".node-version" (
    for /f "usebackq tokens=1 delims= " %%V in (".node-version") do set "NODE_VERSION=%%V"
)
if /i "%NODE_VERSION:~0,1%"=="v" set "NODE_VERSION=%NODE_VERSION:~1%"

set "NODE_ARCH=win-x64"
if /i "%PROCESSOR_ARCHITECTURE%"=="ARM64" set "NODE_ARCH=win-arm64"
if /i "%PROCESSOR_ARCHITEW6432%"=="ARM64" set "NODE_ARCH=win-arm64"
set "NODE_DIR=%TOOLS_DIR%\node-v%NODE_VERSION%-%NODE_ARCH%"

if exist "%NODE_DIR%\node.exe" if exist "%NODE_DIR%\npm.cmd" (
    set "PATH=%NODE_DIR%;%PATH%"
    goto :node_ready
)

where node >nul 2>&1
if errorlevel 1 goto :install_node
where npm.cmd >nul 2>&1
if errorlevel 1 goto :install_node
node -e "const v=process.versions.node.split('.').map(Number),r='%NODE_VERSION%'.split('.').map(Number);for(let i=0;i<3;i++){if((v[i]||0)>(r[i]||0))process.exit(0);if((v[i]||0)<(r[i]||0))process.exit(1)}process.exit(0)" >nul 2>&1
if not errorlevel 1 goto :node_ready

if /i "%~1"=="--static-test" goto :static_test
:install_node

echo Ensuring isolated Node.js v%NODE_VERSION% (%NODE_ARCH%) in .tools\ ...
if not exist "%TOOLS_DIR%" mkdir "%TOOLS_DIR%"
set "NODE_ZIP=%TOOLS_DIR%\node-v%NODE_VERSION%-%NODE_ARCH%.zip"
set "NODE_URL=https://nodejs.org/dist/v%NODE_VERSION%/node-v%NODE_VERSION%-%NODE_ARCH%.zip"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; Invoke-WebRequest -Uri $env:NODE_URL -OutFile $env:NODE_ZIP -UseBasicParsing; Expand-Archive -Path $env:NODE_ZIP -DestinationPath $env:TOOLS_DIR -Force; Remove-Item -Path $env:NODE_ZIP -Force -ErrorAction SilentlyContinue"
if errorlevel 1 (
    if exist "%NODE_ZIP%" del /f /q "%NODE_ZIP%" >nul 2>&1
    echo Failed to download or extract isolated Node.js v%NODE_VERSION%.
    echo Install Node.js ^>= %NODE_VERSION% then retry.
    exit /b 1
)
if not exist "%NODE_DIR%\node.exe" (
    echo Isolated Node.js executable was not found at "%NODE_DIR%\node.exe".
    exit /b 1
)
if not exist "%NODE_DIR%\npm.cmd" (
    echo Isolated npm was not found at "%NODE_DIR%\npm.cmd".
    exit /b 1
)
set "PATH=%NODE_DIR%;%PATH%"

:node_ready

if /i "%~1"=="--static-build" (
    "%PYTHON%" -u browser-runtime\build.py
    if errorlevel 1 exit /b 1
    exit /b 0
)
if /i "%~1"=="--static" (
    "%PYTHON%" -u browser-runtime\build.py --serve
    if errorlevel 1 exit /b 1
    exit /b 0
)
set "PREP_ARGS=--target web --state "%STATE%" --deps-state "%DEPS_STATE%""
if /i "%~1"=="--rebuild" set "PREP_ARGS=%PREP_ARGS% --force-build"
"%PYTHON%" scripts\build\prepare_frontend.py %PREP_ARGS%
if errorlevel 1 exit /b 1
exit /b 0


:static_test
"%PYTHON%" -c "import pytest" >nul 2>&1
if errorlevel 1 (
    echo [Static Web] Installing project test dependencies...
    "%PYTHON%" -m pip install -e ".[dev,collection,desktop]"
    if errorlevel 1 exit /b 1
)
"%PYTHON%" -m pytest -q tests/tooling/test_build_wasm_exts.py
if errorlevel 1 exit /b 1
"%PYTHON%" -m unittest discover -s browser-runtime -p "test_*.py"
if errorlevel 1 exit /b 1
node --test browser-runtime/cloudflare/worker.test.mjs
if errorlevel 1 exit /b 1
exit /b 0
