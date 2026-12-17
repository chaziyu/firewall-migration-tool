@echo off
setlocal EnableExtensions
cd /d "%~dp0"
set "MODE=%~1"
if "%MODE%"=="" set "MODE=fast"
if not "%~3"=="" goto :usage
if /i "%~2"=="--private-ctc" (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\build\desktop.ps1" -Mode "%MODE%" -PrivateCtc
    if errorlevel 1 exit /b 1
    exit /b 0
)
if not "%~2"=="" goto :usage
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\build\desktop.ps1" -Mode "%MODE%"
exit /b %ERRORLEVEL%

:usage
echo Usage: "%~nx0" [fast^|production^|release] [--private-ctc]
exit /b 1
