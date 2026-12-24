@echo off
setlocal EnableExtensions
cd /d "%~dp0"

set "PS_ARGS="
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

:run
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\release\publish_local.ps1" %PS_ARGS%
exit /b %ERRORLEVEL%
