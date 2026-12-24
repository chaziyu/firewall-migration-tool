@echo off
setlocal

for %%I in ("%~dp0..") do set "REPO_ROOT=%%~fI"

set "PYTHON_EXE=%REPO_ROOT%\.venv\Scripts\python.exe"
if not exist "%PYTHON_EXE%" set "PYTHON_EXE=python"

set "CONFIG_PATH=%~1"
if "%CONFIG_PATH%"=="" (
    set /p "CONFIG_PATH=Enter path to firewall config file or folder (.conf/.cfg/.xml): "
)
set "CONFIG_PATH=%CONFIG_PATH:"=%"
if "%CONFIG_PATH%"=="" (
    echo No configuration file or folder provided.
    pause
    exit /b 1
)

set "RUNS=%~2"
if "%RUNS%"=="" (
    set /p "RUNS=Number of upload/reset cycles [20]: "
)
if "%RUNS%"=="" set "RUNS=20"

set "TARGET_URL=%~3"
if "%TARGET_URL%"=="" set "TARGET_URL=http://127.0.0.1:5000/"

set "SOURCE_FLAG=--file"
if exist "%CONFIG_PATH%\*" set "SOURCE_FLAG=--dir"

echo.
"%PYTHON_EXE%" "%REPO_ROOT%\scripts\browser\stress_upload.py" %SOURCE_FLAG% "%CONFIG_PATH%" --runs %RUNS% --url "%TARGET_URL%"
set "EXIT_CODE=%ERRORLEVEL%"

echo.
if not "%EXIT_CODE%"=="0" (
    echo Stress test finished with exit code %EXIT_CODE%.
) else (
    echo Stress test finished successfully.
)
pause
exit /b %EXIT_CODE%
