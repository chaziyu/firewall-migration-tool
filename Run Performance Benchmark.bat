@echo off
setlocal EnableExtensions
pushd "%~dp0"
if errorlevel 1 exit /b 1

rem Default: standard. Optional argument: quick or full.
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" -c "import sys; raise SystemExit(sys.version_info[:2] != (3,14))" >nul 2>&1
    if not errorlevel 1 goto use_venv
)
py -3.14 -c "import sys" >nul 2>&1
if not errorlevel 1 goto use_launcher
python -c "import sys; raise SystemExit(sys.version_info[:2] != (3,14))" >nul 2>&1
if not errorlevel 1 goto use_python

echo Python 3.14 is required. Install it or activate the project environment.
> "Benchmark Setup Error.txt" echo Python 3.14 is required. No benchmark was executed.
popd
exit /b 1

:use_venv
".venv\Scripts\python.exe" scripts\benchmarks\run_performance_benchmark.py %*
goto finish

:use_launcher
py -3.14 scripts\benchmarks\run_performance_benchmark.py %*
goto finish

:use_python
python scripts\benchmarks\run_performance_benchmark.py %*

:finish
set "BENCHMARK_EXIT=%ERRORLEVEL%"
echo.
echo Benchmark exit code: %BENCHMARK_EXIT%
echo See "Benchmark Results - *.txt" in the repository root.
popd
exit /b %BENCHMARK_EXIT%
