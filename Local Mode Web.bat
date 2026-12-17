@echo off
setlocal EnableExtensions DisableDelayedExpansion
cd /d "%~dp0"
title Firewall Tool - Local Mode Web
if /i "%~1"=="--configure-ctc" goto :configure_ctc
if not "%~1"=="" if /i not "%~1"=="--rebuild" if /i not "%~1"=="--fast" (
    echo Usage: "%~nx0" [--rebuild ^| --fast ^| --configure-ctc]
    goto :failed
)
if /i "%~1"=="--rebuild" goto :prepare
if not exist ".venv\Scripts\python.exe" goto :prepare
if /i "%~1"=="--fast" (
    ".venv\Scripts\python.exe" scripts\build\desktop_build_state.py web-start-fast >nul 2>&1
) else (
    ".venv\Scripts\python.exe" scripts\build\desktop_build_state.py web-start-check >nul 2>&1
)
if not errorlevel 1 (
    echo [Startup] Prepared runtime and frontend available.
    goto :launch
)
if /i "%~1"=="--fast" echo [Startup] Fast-start prerequisites missing; running normal preparation.
:prepare
call scripts\web\prepare_runtime.cmd
if errorlevel 1 goto :failed
call scripts\web\prepare_frontend.cmd "%~1"
if errorlevel 1 goto :failed
:launch
".venv\Scripts\python.exe" scripts\web\launch_web.py local
if errorlevel 1 goto :failed
exit /b 0

:configure_ctc
call scripts\web\prepare_runtime.cmd
if errorlevel 1 goto :failed
".venv\Scripts\python.exe" scripts\web\configure_ctc.py
if errorlevel 1 exit /b 1
exit /b 0

:failed
echo Web startup failed. Review the error above.
pause
exit /b 1
