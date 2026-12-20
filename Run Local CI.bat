@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "PYTHONIOENCODING=utf-8"
pushd "%~dp0"
if errorlevel 1 exit /b 1
title Firewall Migration Tool - Local CI
if not exist ".venv\Scripts\python.exe" (
    echo Preparing project Python environment...
    call scripts\web\prepare_runtime.cmd
    if errorlevel 1 goto failed
)
".venv\Scripts\python.exe" -u scripts\testing\run_local_ci.py %*
set "RESULT=%ERRORLEVEL%"
goto finish
:failed
set "RESULT=1"
:finish
echo Local CI exit code: %RESULT%
if "%~1"=="" pause
popd
exit /b %RESULT%
