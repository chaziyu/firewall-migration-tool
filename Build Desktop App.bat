@echo off
setlocal EnableExtensions
cd /d "%~dp0"
set "MODE=%~1"
if "%MODE%"=="" set "MODE=fast"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\build\desktop.ps1" -Mode "%MODE%"
exit /b %ERRORLEVEL%
