@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "PYTHONIOENCODING=utf-8"
pushd "%~dp0"
if errorlevel 1 exit /b 1
title Firewall Migration Tool - Static Web

echo [1/3] Preparing project Python 3.14 environment...
call scripts\web\prepare_runtime.cmd
if errorlevel 1 goto :failed

echo [2/3] Preparing trusted WASM wheels and testing browser transport...
".venv\Scripts\python.exe" -m scripts.build.prepare_wasm
if errorlevel 1 goto :failed
if not defined FWMIGRATE_WASM_WHEEL set "FWMIGRATE_WASM_WHEEL=%CD%\browser-runtime\.cache\wasm-extensions\managed"
".venv\Scripts\python.exe" -m unittest discover -s browser-runtime -p "test_*.py"
if errorlevel 1 goto :failed

echo [3/3] Preparing frontend, building Static Web and serving locally...
call scripts\web\prepare_frontend.cmd --static
if errorlevel 1 goto :failed
popd
exit /b 0

:failed
echo Static Web startup failed. Review the error above.
pause
popd
exit /b 1
