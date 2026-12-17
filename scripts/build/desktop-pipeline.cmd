@echo off
setlocal EnableExtensions
set "ROOT=%~dp0..\.."
cd /d "%ROOT%"

set "MODE=%~1"
if "%MODE%"=="" set "MODE=fast"

if /i not "%MODE%"=="fast" if /i not "%MODE%"=="production" if /i not "%MODE%"=="release" (
    echo Usage: "%~nx0" [fast^|production^|release]
    echo   fast        Incremental Nuitka-hotspots + PyInstaller + WebView2 build ^(default^)
    echo   production  Cached production distribution build with required validation
    echo   release     Clean production rebuild ^(refreshes deps, frontend, C++, and Nuitka^)
    exit /b 1
)

set "NUITKA_CLEAN_FLAG="
set "NATIVE_FORCE_FLAG="
set "USE_BUILD_CACHE=1"
set "PROD_VALIDATION=0"
if /i "%MODE%"=="production" (
    set "PROD_VALIDATION=1"
)
if /i "%MODE%"=="release" (
    set "USE_BUILD_CACHE=0"
    set "PROD_VALIDATION=1"
    set "NUITKA_CLEAN_FLAG=--clean"
    set "NATIVE_FORCE_FLAG=--force"
)

set "PYTHON=%ROOT%\.venv\Scripts\python.exe"
set "UV_PYTHON_INSTALL_DIR=%ROOT%\.python"
set "TOOLS_DIR=%ROOT%\.tools"
set "WEBVIEW2_DIR=%TOOLS_DIR%\webview2"
set "ACCEPTANCE_BUILD_DEFINE="
set "ACCEPTANCE_INNO_DEFINE="
set "INSTALLER_BASE=FirewallMigrationTool-Setup"
set "INSTALLER_ROOT=%ROOT%\installer"
if /i "%FWMIGRATE_ACCEPTANCE_BUILD%"=="1" (
    set "ACCEPTANCE_BUILD_DEFINE=/DFWMIGRATE_ACCEPTANCE_BUILD"
    set "ACCEPTANCE_INNO_DEFINE=/DAcceptanceBuild=1"
    set "INSTALLER_ROOT=%ROOT%\installer\acceptance-build"
    set "INSTALLER_BASE=FirewallMigrationTool-Acceptance-Setup"
    echo Building isolated desktop acceptance package.
)
set "PRIVATE_CTC_DEFINE="
if not "%~2"=="" if /i not "%~2"=="--private-ctc" goto :failed
if /i "%~2"=="--private-ctc" (
    if defined CI goto :failed
    if defined GITHUB_ACTIONS goto :failed
    if /i "%FWMIGRATE_ACCEPTANCE_BUILD%"=="1" goto :failed
    set "INSTALLER_ROOT=%ROOT%\installer\ctc-private"
    set "INSTALLER_BASE=FirewallMigrationTool-CTC-Private-Setup"
    echo Building private CTC installer. Do not publish this artifact.
)
set "INSTALLER_BUILD=%INSTALLER_ROOT%\build"
set "UV_BIN="

where node >nul 2>&1
if errorlevel 1 (
    echo Node.js was not found. Install Node.js, then run this file again.
    goto :failed
)
where npm >nul 2>&1
if errorlevel 1 (
    echo npm was not found. Install Node.js with npm, then retry.
    goto :failed
)

where uv >nul 2>&1
if not errorlevel 1 (
    set "UV_BIN=uv"
    goto :uv_ready
)
if exist "%TOOLS_DIR%\uv.exe" (
    set "UV_BIN=%TOOLS_DIR%\uv.exe"
    goto :uv_ready
)

echo Bootstrapping isolated uv into .tools\ ...
if not exist "%TOOLS_DIR%" mkdir "%TOOLS_DIR%"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$env:UV_INSTALL_DIR='%TOOLS_DIR%'; $env:UV_NO_MODIFY_PATH='1'; irm https://astral.sh/uv/install.ps1 | iex"
if errorlevel 1 (
    echo Failed to download uv. Install uv manually, then retry.
    goto :failed
)
if not exist "%TOOLS_DIR%\uv.exe" (
    echo uv.exe was not found in .tools\ after installation.
    goto :failed
)
set "UV_BIN=%TOOLS_DIR%\uv.exe"

:uv_ready
if exist "%PYTHON%" (
    "%PYTHON%" -c "import struct, sys; assert sys.version_info[:2] == (3, 14) and struct.calcsize('P') == 8" >nul 2>&1
    if not errorlevel 1 goto :python_ready
    echo Existing .venv is incompatible or incomplete. Rebuilding with Python 3.14...
    rmdir /s /q "%ROOT%\.venv"
)

echo Ensuring isolated Python 3.14 runtime in .python\ ...
"%UV_BIN%" python install 3.14
if errorlevel 1 goto :failed

echo Creating .venv with Python 3.14...
"%UV_BIN%" venv .venv --python 3.14
if errorlevel 1 goto :failed

:python_ready
if "%USE_BUILD_CACHE%"=="1" (
    "%PYTHON%" scripts\build\desktop_build_state.py dependencies-check --state "%INSTALLER_BUILD%\dependencies.fingerprint"
    if not errorlevel 1 (
        echo Skipping Python dependency install in %MODE% mode ^(fingerprint matches^).
        goto :deps_ready
    )
)

echo Installing/updating pinned backend and desktop build dependencies via uv...
"%UV_BIN%" pip install --python "%PYTHON%" --reinstall-package firewall-migration-tool -e ".[collection,desktop]" -r scripts\build\desktop-requirements.txt
if errorlevel 1 goto :failed

:deps_ready
"%PYTHON%" scripts\build\desktop_build_state.py dependencies-write --state "%INSTALLER_BUILD%\dependencies.fingerprint"
if errorlevel 1 goto :failed
set "NATIVE_OBJ_DIR=%INSTALLER_BUILD%\native_launcher"
"%PYTHON%" scripts\desktop_version.py --generate "%NATIVE_OBJ_DIR%"
if errorlevel 1 goto :failed
set "APP_VERSION="
set /p "APP_VERSION="<"%NATIVE_OBJ_DIR%\version.txt"
if not defined APP_VERSION goto :failed
"%PYTHON%" -c "from importlib.metadata import version; v = version('firewall-migration-tool'); raise SystemExit(0 if v == '%APP_VERSION%' else f'Package metadata version {v} does not match installer version %APP_VERSION%.')"
if errorlevel 1 goto :failed

if "%USE_BUILD_CACHE%"=="1" (
    "%PYTHON%" scripts\build\desktop_build_state.py check --state "%INSTALLER_BUILD%\frontend.fingerprint"
    if not errorlevel 1 (
        echo Skipping frontend build in %MODE% mode ^(fingerprint matches^).
        goto :frontend_ready
    )
)

echo Building frontend production bundle...
call npm --prefix src\frontend ci
if errorlevel 1 goto :failed
call npm --prefix src\frontend run build
if errorlevel 1 goto :failed

if not exist "src\frontend\dist\index.html" (
    echo Frontend build did not produce src\frontend\dist\index.html.
    goto :failed
)
"%PYTHON%" scripts\build\desktop_build_state.py write --state "%INSTALLER_BUILD%\frontend.fingerprint"
if errorlevel 1 goto :failed

:frontend_ready
set "PYTHON3T_DLL="
set "EXTRA_PYINSTALLER_ARGS="
for /f "usebackq delims=" %%D in (`call "%PYTHON%" -c "import pathlib, sys; p = pathlib.Path(sys.base_prefix) / 'abi3t-compat' / 'python3t.dll'; print(p if p.is_file() else '')"`) do set "PYTHON3T_DLL=%%D"
if defined PYTHON3T_DLL (
    set "EXTRA_PYINSTALLER_ARGS=--add-binary "%PYTHON3T_DLL%;.""
)

set "COMMON_PYINSTALLER_ARGS=--noconfirm --clean --windowed --noupx --name fwmigrate-server --icon "%ROOT%\scripts\assets\app.ico" --manifest "%ROOT%\scripts\assets\FirewallMigrationTool.manifest" --workpath "%INSTALLER_BUILD%\pyinstaller_work" --specpath "%INSTALLER_BUILD%\pyinstaller_spec" --distpath "%INSTALLER_BUILD%\pyinstaller_dist" %EXTRA_PYINSTALLER_ARGS% --copy-metadata firewall-migration-tool --collect-submodules fwmigrate --collect-submodules waitress --collect-data fwmigrate --collect-data tzdata --exclude-module webview --exclude-module pythonnet --exclude-module clr_loader --exclude-module gunicorn --exclude-module pytest --exclude-module _pytest --exclude-module pip --exclude-module setuptools --exclude-module wheel --exclude-module fwmigrate.main --exclude-module tkinter --exclude-module unittest --exclude-module doctest --exclude-module pdb"

set "WEBVIEW2_INC=%WEBVIEW2_DIR%\build\native\include"
set "WEBVIEW2_LIB=%WEBVIEW2_DIR%\build\native\x64\WebView2LoaderStatic.lib"
if not exist "%WEBVIEW2_INC%\WebView2.h" goto :fetch_webview2
if not exist "%WEBVIEW2_LIB%" goto :fetch_webview2
goto :webview2_ready

:fetch_webview2
echo Fetching Microsoft.Web.WebView2 SDK into .tools\webview2\ ...
if not exist "%WEBVIEW2_DIR%" mkdir "%WEBVIEW2_DIR%"
powershell -NoProfile -ExecutionPolicy Bypass -Command "Invoke-WebRequest -Uri 'https://www.nuget.org/api/v2/package/Microsoft.Web.WebView2/1.0.2903.40' -OutFile '%WEBVIEW2_DIR%\webview2.nupkg.zip'; Expand-Archive -Path '%WEBVIEW2_DIR%\webview2.nupkg.zip' -DestinationPath '%WEBVIEW2_DIR%' -Force; Remove-Item '%WEBVIEW2_DIR%\webview2.nupkg.zip' -Force"
if errorlevel 1 goto :failed
if not exist "%WEBVIEW2_INC%\WebView2.h" goto :failed
if not exist "%WEBVIEW2_LIB%" goto :failed

:webview2_ready
set "VCVARS64="
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if exist "%VSWHERE%" (
    for /f "usebackq delims=" %%I in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do (
        if exist "%%~I\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS64=%%~I\VC\Auxiliary\Build\vcvars64.bat"
    )
)
if not defined VCVARS64 (
    where cl.exe >nul 2>&1
    if errorlevel 1 (
        echo MSVC C++ build tools ^(cl.exe / vcvars64.bat^) were not found.
        goto :failed
    )
)

set "ISCC="
for %%P in (
    "%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
    "%ProgramFiles%\Inno Setup 6\ISCC.exe"
    "%LocalAppData%\Programs\Inno Setup 6\ISCC.exe"
) do (
    if exist "%%~P" (
        set "ISCC=%%~P"
        goto :found_iscc
    )
)
for /f "delims=" %%P in ('where ISCC.exe 2^>nul') do (
    set "ISCC=%%~P"
    goto :found_iscc
)

:found_iscc
if "%ISCC%"=="" (
    echo.
    echo Inno Setup 6 ^(ISCC.exe^) was not found.
    echo Install it with: winget install JRSoftware.InnoSetup
    goto :failed
)

echo.
echo Compiling native C++17 Python extensions...
"%PYTHON%" scripts\build\build_native_exts.py --obj-dir "%INSTALLER_BUILD%\native_exts" %NATIVE_FORCE_FLAG%
if errorlevel 1 goto :failed

echo.
echo Compiling Nuitka hot modules and staging mixed source tree...
"%PYTHON%" scripts\build\build_nuitka_modules.py %NUITKA_CLEAN_FLAG% --build-root "%INSTALLER_BUILD%"
if errorlevel 1 goto :failed

echo.
echo Packaging hybrid Nuitka + PyInstaller backend ^(version %APP_VERSION%, mode %MODE%^)...
"%PYTHON%" scripts\build\build_nuitka_modules.py --build-root "%INSTALLER_BUILD%" --run-pyinstaller -- --onedir %COMMON_PYINSTALLER_ARGS% scripts\desktop_server.py
if errorlevel 1 goto :failed

echo.
echo Staging desktop distribution directory...
set "STAGE_DIR=%INSTALLER_ROOT%\dist\FirewallMigrationTool"
if exist "%STAGE_DIR%" rmdir /s /q "%STAGE_DIR%"
mkdir "%STAGE_DIR%\backend"
if errorlevel 1 goto :failed
xcopy /E /I /Q /Y "%INSTALLER_BUILD%\pyinstaller_dist\fwmigrate-server\*" "%STAGE_DIR%\backend\" >nul
if errorlevel 1 goto :failed
xcopy /E /I /Q /Y "%ROOT%\src\frontend\dist\*" "%STAGE_DIR%\frontend_dist\" >nul
if errorlevel 1 goto :failed

echo.
echo Verifying frozen backend loads compiled .pyd extensions...
"%PYTHON%" scripts\build\build_nuitka_modules.py --verify-dist "%STAGE_DIR%\backend"
if errorlevel 1 goto :failed

echo.
echo Compiling native Win32 WebView2 launcher...
if defined VCVARS64 (
    call "%VCVARS64%" >nul
    if errorlevel 1 goto :failed
cd /d "%ROOT%"
)
rc.exe /nologo /i "%NATIVE_OBJ_DIR%" /fo "%NATIVE_OBJ_DIR%\resource.res" "%ROOT%\scripts\native_launcher\resource.rc"
if errorlevel 1 goto :failed
set "SIGNER_DEFINE="
if defined FWMIGRATE_TRUSTED_PUBLISHER_SHA1 set "SIGNER_DEFINE=/DFWMIGRATE_TRUSTED_PUBLISHER_SHA1=%FWMIGRATE_TRUSTED_PUBLISHER_SHA1%"


cl.exe /nologo /O2 /MT /EHsc /utf-8 /std:c++17 /DUNICODE /D_UNICODE /DNDEBUG /I "%NATIVE_OBJ_DIR%" /I "%ROOT%\scripts\native_launcher" %ACCEPTANCE_BUILD_DEFINE% %SIGNER_DEFINE% /I "%WEBVIEW2_INC%" /Fo"%NATIVE_OBJ_DIR%\\" /Fe"%STAGE_DIR%\FirewallMigrationTool.exe" @scripts\build\native_launcher_sources.rsp "%NATIVE_OBJ_DIR%\resource.res" /link /SUBSYSTEM:WINDOWS "%WEBVIEW2_LIB%" user32.lib gdi32.lib shell32.lib ole32.lib oleaut32.lib shlwapi.lib advapi32.lib crypt32.lib bcrypt.lib winhttp.lib wintrust.lib version.lib
if errorlevel 1 goto :failed
if not exist "%NATIVE_OBJ_DIR%\updater" mkdir "%NATIVE_OBJ_DIR%\updater"
rc.exe /nologo /i "%NATIVE_OBJ_DIR%" /fo "%NATIVE_OBJ_DIR%\updater_resource.res" "%ROOT%\scripts\native_launcher\updater_resource.rc"
if errorlevel 1 goto :failed
cl.exe /nologo /O2 /MT /EHsc /utf-8 /std:c++17 /DUNICODE /D_UNICODE /DNDEBUG /I "%ROOT%\scripts\native_launcher" %ACCEPTANCE_BUILD_DEFINE% %SIGNER_DEFINE% /Fo"%NATIVE_OBJ_DIR%\updater\\" /Fe"%STAGE_DIR%\FirewallMigrationToolUpdater.exe" @scripts\build\native_updater_sources.rsp "%NATIVE_OBJ_DIR%\updater_resource.res" /link /SUBSYSTEM:WINDOWS user32.lib gdi32.lib shell32.lib advapi32.lib bcrypt.lib comctl32.lib crypt32.lib wintrust.lib version.lib uxtheme.lib
if errorlevel 1 goto :failed

cd /d "%ROOT%"

echo.
if defined FWMIGRATE_SIGNING_CERT_PATH (
    where signtool.exe >nul 2>&1
    if errorlevel 1 (
        echo signtool.exe was not found, but a signing certificate was configured.
        goto :failed
    )
    signtool.exe sign /f "%FWMIGRATE_SIGNING_CERT_PATH%" /p "%FWMIGRATE_SIGNING_CERT_PASSWORD%" /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 "%STAGE_DIR%\FirewallMigrationTool.exe"
    if errorlevel 1 goto :failed
    signtool.exe sign /f "%FWMIGRATE_SIGNING_CERT_PATH%" /p "%FWMIGRATE_SIGNING_CERT_PASSWORD%" /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 "%STAGE_DIR%\FirewallMigrationToolUpdater.exe"
    if errorlevel 1 goto :failed
)
if /i "%~2"=="--private-ctc" (
    "%PYTHON%" scripts\build\prepare_ctc_provider.py --output "%INSTALLER_BUILD%\provider.json"
    if errorlevel 1 goto :failed
    set "PRIVATE_CTC_DEFINE=/DPrivateCtc=1"
)
echo Building Windows installer ^(Compression=lzma2/fast^)...
"%PYTHON%" scripts\desktop_version.py --verify "%STAGE_DIR%\FirewallMigrationTool.exe"
if errorlevel 1 goto :failed

if "%PROD_VALIDATION%"=="1" (
    if /i not "%FWMIGRATE_ACCEPTANCE_BUILD%"=="1" (
        del /q "%INSTALLER_ROOT%\%INSTALLER_BASE%-*.exe" 2>nul
        del /q "%INSTALLER_ROOT%\SHA256SUMS.txt" 2>nul
        del /q "%INSTALLER_ROOT%\SHA256SUMS.txt.sig" 2>nul
    )
)

"%ISCC%" /DAppVersion=%APP_VERSION% %ACCEPTANCE_INNO_DEFINE% %PRIVATE_CTC_DEFINE% /DStageDir="%STAGE_DIR%" /DOutputDirPath="%INSTALLER_ROOT%" "%ROOT%\scripts\installer\FirewallMigrationTool.iss"
if errorlevel 1 goto :failed

if "%PROD_VALIDATION%"=="1" (
    if /i not "%FWMIGRATE_ACCEPTANCE_BUILD%"=="1" if /i not "%~2"=="--private-ctc" (
        "%PYTHON%" scripts\release\check_version.py --tag "v%APP_VERSION%" --installer "%INSTALLER_ROOT%\%INSTALLER_BASE%-%APP_VERSION%.exe"
        if errorlevel 1 goto :failed
    )
)

echo.
echo Installer build complete: "%INSTALLER_ROOT%\%INSTALLER_BASE%-%APP_VERSION%.exe"
call :write_checksums
if errorlevel 1 goto :failed
exit /b 0

:write_checksums
"%PYTHON%" scripts\release\generate_checksums.py --installer-dir "%INSTALLER_ROOT%" --pattern "%INSTALLER_BASE%-*.exe"
if errorlevel 1 exit /b 1
echo Checksum manifest complete: "%INSTALLER_ROOT%\SHA256SUMS.txt"
exit /b 0

:failed
echo.
echo Nuitka hybrid desktop build failed.
exit /b 1
