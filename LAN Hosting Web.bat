@echo off
setlocal EnableExtensions DisableDelayedExpansion
cd /d "%~dp0"
title Firewall Tool - LAN Hosting Web
set "BUILD_MODE="
set "CTC_MODE="
:parse_args
if "%~1"=="" goto :parsed
if /i "%~1"=="--ctc-test" (
    if defined CTC_MODE goto :usage
    set "CTC_MODE=--ctc-test"
    shift
    goto :parse_args
)
if /i "%~1"=="--fast" goto :build_arg
if /i "%~1"=="--rebuild" goto :build_arg
goto :usage
:build_arg
if defined BUILD_MODE goto :usage
set "BUILD_MODE=%~1"
shift
goto :parse_args
:usage
echo Usage: "%~nx0" [--rebuild ^| --fast] [--ctc-test]
goto :failed
:parsed
if /i "%BUILD_MODE%"=="--rebuild" goto :prepare
if not exist ".venv\Scripts\python.exe" goto :prepare
if /i "%BUILD_MODE%"=="--fast" (
    ".venv\Scripts\python.exe" scripts\build\desktop_build_state.py web-start-fast >nul 2>&1
) else (
    ".venv\Scripts\python.exe" scripts\build\desktop_build_state.py web-start-check >nul 2>&1
)
if not errorlevel 1 (
    echo [Startup] Prepared runtime and frontend available.
    goto :launch
)
if /i "%BUILD_MODE%"=="--fast" echo [Startup] Fast-start prerequisites missing; running normal preparation.
:prepare
call scripts\web\prepare_runtime.cmd
if errorlevel 1 goto :failed
call scripts\web\prepare_frontend.cmd "%BUILD_MODE%"
if errorlevel 1 goto :failed
:launch
".venv\Scripts\python.exe" scripts\web\launch_web.py lan %CTC_MODE%
if errorlevel 1 goto :failed
exit /b 0

:failed
echo Web startup failed. Review the error above.
pause
exit /b 1
