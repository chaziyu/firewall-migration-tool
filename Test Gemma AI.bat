@echo off
setlocal EnableExtensions DisableDelayedExpansion
cd /d "%~dp0"
title Firewall Tool - Gemma AI Benchmark
call scripts\web\prepare_runtime.cmd
if errorlevel 1 goto :failed
call scripts\web\prepare_frontend.cmd
if errorlevel 1 goto :failed
".venv\Scripts\python.exe" -m scripts.benchmarks.benchmark_gemma_chat --interactive %*
if errorlevel 1 goto :failed
echo.
echo Test complete. Opening normal Local Mode Web.
call "Local Mode Web.bat" --fast
exit /b %errorlevel%
:failed
echo.
echo Benchmark did not complete successfully. Review the output above.
pause
exit /b 1
