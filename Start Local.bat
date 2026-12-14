@echo off
setlocal EnableExtensions
cd /d "%~dp0"

set "PYTHON=%~dp0.venv\Scripts\python.exe"
set "UV_PYTHON_INSTALL_DIR=%~dp0.python"
set "TOOLS_DIR=%~dp0.tools"
set "UV_BIN="
set "START_MODE="

echo Firewall Migration Tool
echo ====================================
echo [1] Local Mode (Default)
echo [2] LAN Hosting Mode
set /p "START_MODE=Select mode [1/2]: "
if "%START_MODE%"=="" set "START_MODE=1"
if not "%START_MODE%"=="1" if not "%START_MODE%"=="2" (
    echo Invalid selection "%START_MODE%". Please enter 1 or 2.
    goto :failed
)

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
where npm >nul 2>&1
if errorlevel 1 goto :install_node
node -e "const v=process.versions.node.split('.').map(Number),r='%NODE_VERSION%'.split('.').map(Number);for(let i=0;i<3;i++){if((v[i]||0)>(r[i]||0))process.exit(0);if((v[i]||0)<(r[i]||0))process.exit(1)}process.exit(0)" >nul 2>&1
if not errorlevel 1 goto :node_ready

:install_node

echo Ensuring isolated Node.js v%NODE_VERSION% (%NODE_ARCH%) in .tools\ ...
if not exist "%TOOLS_DIR%" mkdir "%TOOLS_DIR%"
set "NODE_ZIP=%TOOLS_DIR%\node-v%NODE_VERSION%-%NODE_ARCH%.zip"
set "NODE_URL=https://nodejs.org/dist/v%NODE_VERSION%/node-v%NODE_VERSION%-%NODE_ARCH%.zip"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ProgressPreference='SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; Invoke-WebRequest -Uri '%NODE_URL%' -OutFile '%NODE_ZIP%' -UseBasicParsing; Expand-Archive -Path '%NODE_ZIP%' -DestinationPath '%TOOLS_DIR%' -Force; Remove-Item -Path '%NODE_ZIP%' -Force -ErrorAction SilentlyContinue"
if errorlevel 1 (
    if exist "%NODE_ZIP%" del /f /q "%NODE_ZIP%" >nul 2>&1
    echo Failed to download or extract isolated Node.js v%NODE_VERSION%.
    echo Install Node.js ^>= %NODE_VERSION% or provide a prebuilt src\frontend\dist folder, then retry.
    goto :failed
)
if not exist "%NODE_DIR%\node.exe" (
    echo Isolated Node.js executable was not found at "%NODE_DIR%\node.exe".
    goto :failed
)
if not exist "%NODE_DIR%\npm.cmd" (
    echo Isolated npm was not found at "%NODE_DIR%\npm.cmd".
    goto :failed
)
set "PATH=%NODE_DIR%;%PATH%"

:node_ready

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
if "%START_MODE%"=="2" goto :lan_mode

echo Starting Firewall Migration Tool on http://127.0.0.1:5000/
echo Press Ctrl+C in this window to stop the server.
start "" /b powershell -NoProfile -WindowStyle Hidden -Command "$deadline = (Get-Date).AddSeconds(30); while ((Get-Date) -lt $deadline) { try { $c = [System.Net.Sockets.TcpClient]::new('127.0.0.1', 5000); $c.Close(); Start-Process 'http://127.0.0.1:5000/'; exit 0 } catch { Start-Sleep -Milliseconds 100 } }"
"%PYTHON%" -m fwmigrate.main serve --host 127.0.0.1 --port 5000
if errorlevel 1 goto :failed
exit /b 0

:lan_mode
"%PYTHON%" -c "import waitress" >nul 2>&1
if errorlevel 1 (
    echo Installing Waitress for LAN Hosting Mode...
    if defined UV_BIN (
        "%UV_BIN%" pip install --python "%PYTHON%" "waitress==3.0.2"
    ) else (
        where uv >nul 2>&1
        if not errorlevel 1 (
            uv pip install --python "%PYTHON%" "waitress==3.0.2"
        ) else if exist "%TOOLS_DIR%\uv.exe" (
            "%TOOLS_DIR%\uv.exe" pip install --python "%PYTHON%" "waitress==3.0.2"
        ) else (
            "%PYTHON%" -m pip install "waitress==3.0.2"
        )
    )
    if errorlevel 1 (
        echo Failed to install Waitress.
        goto :failed
    )
)

set "LAN_LIST_FILE=%TEMP%\fwmigrate_lan_%RANDOM%.txt"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$exclude = 'Virtual|Hyper-V|VMware|VirtualBox|vEthernet|WSL|TAP|TUN|WireGuard|OpenVPN|AnyConnect|GlobalProtect|Fortinet|VPN|Bluetooth|Docker|Loopback'; $adapters = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' -and -not $_.Virtual -and $_.InterfaceDescription -notmatch $exclude -and $_.Name -notmatch $exclude }; $rows = @(); foreach ($a in $adapters) { $ips = Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' }; foreach ($ip in $ips) { $rows += [PSCustomObject]@{ IP = $ip.IPAddress; Alias = $a.Name; Desc = $a.InterfaceDescription } } }; $i = 1; $out = foreach ($r in $rows) { '{0}|{1}|{2}|{3}' -f $i++, $r.IP, $r.Alias, $r.Desc }; Set-Content -Path '%LAN_LIST_FILE%' -Value $out -Encoding Ascii"

set "LAN_COUNT=0"
if exist "%LAN_LIST_FILE%" (
    for /f "usebackq tokens=1-4 delims=|" %%A in ("%LAN_LIST_FILE%") do (
        set "LAN_COUNT=%%A"
        set "LAN_IP_%%A=%%B"
        set "LAN_IFACE_%%A=%%C"
        set "LAN_DESC_%%A=%%D"
    )
    del /f /q "%LAN_LIST_FILE%" >nul 2>&1
)

set "LAN_IP="
set "LAN_IFACE="
if "%LAN_COUNT%"=="0" goto :lan_manual_ip
if "%LAN_COUNT%"=="1" goto :lan_single_ip

echo.
echo Available LAN interfaces:
for /l %%I in (1,1,%LAN_COUNT%) do (
    call echo   [%%I] %%LAN_IFACE_%%I%% ^(%%LAN_IP_%%I%% - %%LAN_DESC_%%I%%^)
)
set "LAN_CHOICE="
set /p "LAN_CHOICE=Select interface [1-%LAN_COUNT%, default 1]: "
if "%LAN_CHOICE%"=="" set "LAN_CHOICE=1"
call set "LAN_IP=%%LAN_IP_%LAN_CHOICE%%%"
call set "LAN_IFACE=%%LAN_IFACE_%LAN_CHOICE%%%"
goto :lan_ip_check

:lan_single_ip
set "LAN_IP=%LAN_IP_1%"
set "LAN_IFACE=%LAN_IFACE_1%"
echo Detected LAN interface: %LAN_IFACE_1% ^(%LAN_IP_1% - %LAN_DESC_1%^)
goto :lan_ip_check

:lan_manual_ip
echo No physical LAN IPv4 adapter was automatically detected.
set /p "LAN_IP=Enter LAN IPv4 address to bind: "
set "LAN_IFACE=%LAN_IP%"

:lan_ip_check
if not defined LAN_IP (
    set /p "LAN_IP=Enter LAN IPv4 address to bind: "
)
if not defined LAN_IP (
    echo A valid LAN IPv4 address is required.
    goto :failed
)
if not defined LAN_IFACE set "LAN_IFACE=%LAN_IP%"

set "LAN_PORT="
set /p "LAN_PORT=Port [5000]: "
if "%LAN_PORT%"=="" set "LAN_PORT=5000"

set "LAN_DNS="
set /p "LAN_DNS=Optional internal DNS hostname (Enter to skip): "

if not defined FWMIGRATE_WEB_USERNAME (
    set /p "FWMIGRATE_WEB_USERNAME=LAN Basic Auth username [fwmigrate]: "
)
if not defined FWMIGRATE_WEB_USERNAME set "FWMIGRATE_WEB_USERNAME=fwmigrate"

if not defined FWMIGRATE_WEB_PASSWORD (
    for /f "usebackq delims=" %%P in (`powershell -NoProfile -Command "$s = Read-Host 'LAN Basic Auth password (required)' -AsSecureString; if ($s.Length -gt 0) { [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)) }"`) do set "FWMIGRATE_WEB_PASSWORD=%%P"
)
if not defined FWMIGRATE_WEB_PASSWORD (
    echo LAN authentication password is required. Aborting ^(fail-closed^).
    goto :failed
)

for /f "usebackq delims=" %%H in (`powershell -NoProfile -Command "[System.Net.Dns]::GetHostName().ToLowerInvariant()"`) do set "LAN_HOSTNAME=%%H"
set "FWMIGRATE_WEB_MODE=public"
set "FWMIGRATE_REQUIRE_WEB_AUTH=1"
set "FWMIGRATE_TRUSTED_PROXY_FOR=0"
set "FWMIGRATE_TRUSTED_PROXY_PROTO=0"
set "FWMIGRATE_ALLOWED_HOSTS=%LAN_IP%"
if defined LAN_HOSTNAME set "FWMIGRATE_ALLOWED_HOSTS=%FWMIGRATE_ALLOWED_HOSTS%,%LAN_HOSTNAME%"
if defined LAN_DNS set "FWMIGRATE_ALLOWED_HOSTS=%FWMIGRATE_ALLOWED_HOSTS%,%LAN_DNS%"

echo.
echo Note: Plain HTTP Basic Auth is for isolated synthetic testing only.
echo       Use a trusted HTTPS reverse proxy before handling real customer configs.
echo       Ensure Windows Firewall allows TCP port %LAN_PORT% only on approved internal subnets.
echo.

if defined LAN_DNS (
    "%PYTHON%" -m fwmigrate.main serve --lan --host "%LAN_IP%" --port %LAN_PORT% --threads 4 --interface-name "%LAN_IFACE%" --dns-hostname "%LAN_DNS%"
) else (
    "%PYTHON%" -m fwmigrate.main serve --lan --host "%LAN_IP%" --port %LAN_PORT% --threads 4 --interface-name "%LAN_IFACE%"
)
if errorlevel 1 goto :failed
exit /b 0

:failed
echo Local startup failed.
echo If dependencies are missing, run:
echo   .venv\Scripts\python.exe -m pip install -e ".[collection]"
pause
exit /b 1
