@echo off
setlocal EnableExtensions DisableDelayedExpansion
cd /d "%~dp0"
title Firewall Tool - LAN Hosting CTC Test
set "BUILD_MODE=%~1"
if not "%~2"=="" goto :usage
if not "%BUILD_MODE%"=="" if /i not "%BUILD_MODE%"=="--fast" if /i not "%BUILD_MODE%"=="--rebuild" goto :usage
goto :parsed
:usage
echo Usage: "%~nx0" [--rebuild ^| --fast]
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
".venv\Scripts\python.exe" scripts\web\launch_web.py lan --ctc-test
if errorlevel 1 goto :failed
exit /b 0

:failed
echo Web startup failed. Review the error above.
pause
exit /b 1
