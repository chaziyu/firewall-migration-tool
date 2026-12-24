@echo off
setlocal EnableExtensions
cd /d "%~dp0"

set "MODE=%~1"
if "%MODE%"=="" set "MODE=installer"

if /i not "%MODE%"=="installer" (
    echo Usage: "%~nx0" [installer]
    echo   installer Build the Nuitka --standalone app and Windows Setup installer ^(default; requires Inno Setup 6^)
    exit /b 1
)

set "PYTHON=%~dp0.venv\Scripts\python.exe"

where node >nul 2>&1
if errorlevel 1 (
    echo Node.js was not found. Install Node.js, then run this file again.
    goto :failed
)
where npm >nul 2>&1
if errorlevel 1 (
    echo npm was not found. Install Node.js with npm, then retry.
    goto :failed
)

if not exist "%PYTHON%" (
    echo Creating the Python environment...
    python -m venv .venv
    if errorlevel 1 (
        echo Install Python 3.14 or newer and add it to PATH, then retry.
        goto :failed
    )
)

echo Installing/updating backend and Nuitka desktop packaging dependencies...
"%PYTHON%" -m pip install -e ".[collection]" nuitka ordered-set zstandard pywebview
if errorlevel 1 goto :failed

for /f "tokens=3 delims= " %%V in ('findstr /b /c:"version = " pyproject.toml') do set "APP_VERSION=%%~V"
if "%APP_VERSION%"=="" set "APP_VERSION=0.0.2"

echo Building frontend production bundle...
if exist "src\frontend\node_modules" (
    call npm --prefix src\frontend install
) else (
    call npm --prefix src\frontend ci
)
if errorlevel 1 goto :failed
call npm --prefix src\frontend run build
if errorlevel 1 goto :failed

if not exist "src\frontend\dist\index.html" (
    echo Frontend build did not produce src\frontend\dist\index.html.
    goto :failed
)

set "ISCC="
for %%P in (
    "%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
    "%ProgramFiles%\Inno Setup 6\ISCC.exe"
    "%LocalAppData%\Programs\Inno Setup 6\ISCC.exe"
) do (
    if exist "%%~P" (
        set "ISCC=%%~P"
        goto :found_iscc
    )
)
for /f "delims=" %%P in ('where ISCC.exe 2^>nul') do (
    set "ISCC=%%~P"
    goto :found_iscc
)

:found_iscc
if "%ISCC%"=="" (
    echo.
    echo Inno Setup 6 ^(ISCC.exe^) was not found.
    echo Install it with: winget install JRSoftware.InnoSetup
    goto :failed
)

echo.
echo Compiling Nuitka --standalone bundle ^(version %APP_VERSION%^)...
"%PYTHON%" -m nuitka ^
    --standalone ^
    --assume-yes-for-downloads ^
    --windows-console-mode=disable ^
    --output-dir=build\nuitka ^
    --output-filename=FirewallMigrationTool.exe ^
    --windows-icon-from-ico="%~dp0scripts\assets\app.ico" ^
    --include-data-dir="%~dp0src\frontend\dist=frontend_dist" ^
    --include-data-files="%~dp0scripts\assets\splash.png=assets/splash.png" ^
    --include-package=fwmigrate ^
    --include-package-data=fwmigrate ^
    --include-package-data=tzdata ^
    --include-package-data=pythonnet ^
    --include-package-data=clr_loader ^
    --include-distribution-metadata=firewall-migration-tool ^
    --nofollow-import-to=pytest ^
    --nofollow-import-to=_pytest ^
    --nofollow-import-to=gunicorn ^
    --nofollow-import-to=pip ^
    --nofollow-import-to=setuptools ^
    --nofollow-import-to=wheel ^
    --nofollow-import-to=fwmigrate.main ^
    --nofollow-import-to=tkinter ^
    --nofollow-import-to=unittest ^
    --nofollow-import-to=doctest ^
    --nofollow-import-to=pydoc ^
    --nofollow-import-to=pdb ^
    scripts\desktop_launcher.py
if errorlevel 1 goto :failed

set "MT_EXE="
for /f "delims=" %%P in ('where mt.exe 2^>nul') do (
    set "MT_EXE=%%~P"
    goto :found_mt
)
for /d %%D in ("%ProgramFiles(x86)%\Windows Kits\10\bin\*") do (
    if exist "%%~D\x64\mt.exe" set "MT_EXE=%%~D\x64\mt.exe"
)
:found_mt
if not "%MT_EXE%"=="" (
    echo Embedding application manifest into FirewallMigrationTool.exe...
    "%MT_EXE%" -nologo -manifest "%~dp0scripts\assets\FirewallMigrationTool.manifest" -outputresource:"%~dp0build\nuitka\desktop_launcher.dist\FirewallMigrationTool.exe;#1"
    if errorlevel 1 goto :failed
) else (
    echo Warning: mt.exe not found; skipping Windows manifest embedding.
)

echo.
echo Staging Nuitka output for Inno Setup...
"%PYTHON%" -c "import pathlib, shutil; src = pathlib.Path('build/nuitka/desktop_launcher.dist'); dst = pathlib.Path('dist/FirewallMigrationTool'); fe_src = pathlib.Path('src/frontend/dist'); fe_dst = dst / 'frontend_dist'; shutil.rmtree(dst, ignore_errors=True); dst.parent.mkdir(parents=True, exist_ok=True); shutil.copytree(src, dst); shutil.rmtree(fe_dst, ignore_errors=True); shutil.copytree(fe_src, fe_dst)"
if errorlevel 1 goto :failed

echo.
echo Building Windows installer...
"%ISCC%" /DAppVersion=%APP_VERSION% "%~dp0scripts\installer\FirewallMigrationTool.iss"
if errorlevel 1 goto :failed

echo.
echo Installer build complete: "%~dp0dist\FirewallMigrationTool-Setup-%APP_VERSION%.exe"
call :write_checksums
exit /b 0

:write_checksums
"%PYTHON%" -c "import hashlib, pathlib; dist = pathlib.Path('dist'); target = dist / 'FirewallMigrationTool-Setup-%APP_VERSION%.exe'; lines = [f'{hashlib.sha256(target.read_bytes()).hexdigest().lower()}  {target.name}'] if target.is_file() else []; (dist / 'SHA256SUMS.txt').write_text('\n'.join(lines) + '\n', encoding='utf-8') if lines else None"
if errorlevel 1 (
    echo Warning: Failed to write dist\SHA256SUMS.txt
) else (
    echo Checksum manifest complete: "%~dp0dist\SHA256SUMS.txt"
)
exit /b 0

:failed
echo.
echo Nuitka desktop build failed.
exit /b 1
