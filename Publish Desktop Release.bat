@echo off
setlocal EnableExtensions
cd /d "%~dp0"

set "PS_ARGS="
set "INTERACTIVE="
if "%~1"=="" goto :menu
:parse_args
if "%~1"=="" goto :run
if /i "%~1"=="--dry-run" (
    set "PS_ARGS=%PS_ARGS% -DryRun"
    shift
    goto :parse_args
)
if /i "%~1"=="--build-only" (
    set "PS_ARGS=%PS_ARGS% -BuildOnly"
    shift
    goto :parse_args
)
if /i "%~1"=="--publish-only" (
    set "PS_ARGS=%PS_ARGS% -PublishOnly"
    shift
    goto :parse_args
)
if /i "%~1"=="--replace-existing" (
    set "PS_ARGS=%PS_ARGS% -ReplaceExisting"
    shift
    goto :parse_args
)
echo Usage: "%~nx0" [--dry-run] [--build-only ^| --publish-only] [--replace-existing]
exit /b 1

:menu
set "INTERACTIVE=1"
echo.
echo Firewall Migration Tool - Desktop Release
echo.
echo   1. Build and publish (replace current tag if it exists)
echo   2. Build only (no publication)
echo   3. Publish prepared build (replace current tag if it exists)
echo   4. Dry run (validate without publishing)
echo   0. Exit
echo.
choice /c 12340 /n /m "Select an option: "
set "MENU_CHOICE=%ERRORLEVEL%"
if "%MENU_CHOICE%"=="1" set "PS_ARGS=-ReplaceExisting"
if "%MENU_CHOICE%"=="2" set "PS_ARGS=-BuildOnly"
if "%MENU_CHOICE%"=="3" set "PS_ARGS=-PublishOnly -ReplaceExisting"
if "%MENU_CHOICE%"=="4" set "PS_ARGS=-DryRun -ReplaceExisting"
if "%MENU_CHOICE%"=="5" exit /b 0
if not defined PS_ARGS exit /b 1

:run
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\release\publish_local.ps1" %PS_ARGS%
set "RESULT=%ERRORLEVEL%"
if defined INTERACTIVE pause
exit /b %RESULT%
