@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "PYTHONIOENCODING=utf-8"
pushd "%~dp0"
if errorlevel 1 exit /b 1
title Firewall Migration Tool - Static Web

set "WASM_ARGS="
set "RUN_TESTS="
set "TEST_ONLY="
set "BUILD_ONLY="
set "SERVE_ONLY="
set "STATIC_REBUILD="
:args
if "%~1"=="" goto :start
if /i "%~1"=="--wsl" (
    set "WASM_ARGS=--allow-wsl"
) else if /i "%~1"=="--test" (
    set "RUN_TESTS=1"
) else if /i "%~1"=="--test-only" (
    set "TEST_ONLY=1"
) else if /i "%~1"=="--build-only" (
    set "BUILD_ONLY=1"
) else if /i "%~1"=="--fast" (
    set "SERVE_ONLY=1"
) else if /i "%~1"=="--serve-only" (
    set "SERVE_ONLY=1"
) else if /i "%~1"=="--offline" (
    set "SERVE_ONLY=1"
) else if /i "%~1"=="--rebuild" (
    set "STATIC_REBUILD=1"
) else (
    echo Usage: Run Static Web.bat [--fast ^| --offline ^| --rebuild ^| --build-only ^| --test-only] [--test] [--wsl]
    goto :failed
)
shift
goto :args

:start
if defined SERVE_ONLY (
    if defined RUN_TESTS goto :conflicting
    if defined BUILD_ONLY goto :conflicting
    if defined TEST_ONLY goto :conflicting
    if defined WASM_ARGS goto :conflicting
    if defined STATIC_REBUILD goto :conflicting
    if not exist ".venv\Scripts\python.exe" (
        echo No prepared Python runtime. Run normally once.
        goto :failed
    )
    ".venv\Scripts\python.exe" -u browser-runtime\build.py --serve-only
    if errorlevel 1 goto :failed
    goto :success
)

if defined TEST_ONLY (
    if defined BUILD_ONLY goto :conflicting
    if defined STATIC_REBUILD goto :conflicting
    if defined WASM_ARGS goto :conflicting
)

echo [1/3] Preparing project Python 3.14 environment...
call scripts\web\prepare_runtime.cmd
if errorlevel 1 goto :failed

if defined TEST_ONLY (
    call scripts\web\prepare_frontend.cmd --static-test
    if errorlevel 1 goto :failed
    goto :success
)

echo [2/3] Preparing verified WASM wheels (local cache, GitHub CI, optional WSL)...
".venv\Scripts\python.exe" -m scripts.build.prepare_wasm %WASM_ARGS%
if errorlevel 1 goto :failed
if not defined FWMIGRATE_WASM_WHEEL set "FWMIGRATE_WASM_WHEEL=%CD%\browser-runtime\.cache\wasm-extensions\managed"

if defined RUN_TESTS (
    call scripts\web\prepare_frontend.cmd --static-test
    if errorlevel 1 goto :failed
)

echo [3/3] Preparing frontend, building Static Web and serving locally...
if defined BUILD_ONLY (
    call scripts\web\prepare_frontend.cmd --static-build
) else (
    call scripts\web\prepare_frontend.cmd --static
)
if errorlevel 1 goto :failed

:success
popd
exit /b 0

:conflicting
echo Conflicting modes. Use serve-only/offline or test-only separately from build modes.
:failed
echo Static Web startup failed. Review the error above.
pause
popd
exit /b 1
