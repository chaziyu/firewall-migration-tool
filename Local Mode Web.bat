@echo off
setlocal EnableExtensions DisableDelayedExpansion
cd /d "%~dp0"
title Firewall Tool - Local Mode Web
if not "%~1"=="" if /i not "%~1"=="--rebuild" (
    echo Usage: "%~nx0" [--rebuild]
    goto :failed
)
call scripts\web\prepare_runtime.cmd
if errorlevel 1 goto :failed
call scripts\web\prepare_frontend.cmd "%~1"
if errorlevel 1 goto :failed
".venv\Scripts\python.exe" scripts\web\launch_web.py local
if errorlevel 1 goto :failed
exit /b 0

:failed
echo Web startup failed. Review the error above.
pause
exit /b 1
