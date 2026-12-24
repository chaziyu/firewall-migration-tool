@echo off
setlocal EnableExtensions
pushd "%~dp0..\.."
if errorlevel 1 exit /b 1

rem Fast local benchmark only. Reuse installed dependencies and native binaries.
rem The runner has a global 105-second measurement budget.
if not exist "scripts\benchmarks\benchmark_local_quick.py" (
    echo Quick benchmark runner missing. Fetch the complete branch.
    > "Benchmark Setup Error.txt" echo Quick benchmark runner missing.
    popd
    exit /b 1
)
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" -c "import sys; raise SystemExit(sys.version_info[:2] != (3,14))" >nul 2>&1
    if not errorlevel 1 goto use_venv
)
py -3.14 -c "import sys" >nul 2>&1
if not errorlevel 1 goto use_launcher
python -c "import sys; raise SystemExit(sys.version_info[:2] != (3,14))" >nul 2>&1
if not errorlevel 1 goto use_python
echo Python 3.14 is required. Prepare the normal project environment.
> "Benchmark Setup Error.txt" echo Python 3.14 is required.
popd
exit /b 1

:use_venv
".venv\Scripts\python.exe" scripts\benchmarks\benchmark_local_quick.py
goto finish
:use_launcher
py -3.14 scripts\benchmarks\benchmark_local_quick.py
goto finish
:use_python
python scripts\benchmarks\benchmark_local_quick.py

:finish
set "BENCHMARK_EXIT=%ERRORLEVEL%"
echo Benchmark exit code: %BENCHMARK_EXIT%
echo See "Benchmark Results - *.txt" in the repository root.
popd
exit /b %BENCHMARK_EXIT%
