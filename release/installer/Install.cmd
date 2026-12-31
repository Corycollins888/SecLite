@echo off
setlocal EnableExtensions
cd /d "%~dp0"

rem Per-machine install into Program Files requires administrator rights.
fltmc >nul 2>&1
if not errorlevel 1 goto elevated

echo.
echo SecLite setup needs administrator access to install under Program Files.
echo Requesting elevation...
set "SELF=%~f0"
powershell -NoProfile -ExecutionPolicy Bypass -Command "try { $p = Start-Process -FilePath $env:SELF -Verb RunAs -PassThru -Wait -ErrorAction Stop; exit $p.ExitCode } catch { exit 1 }"
if errorlevel 1 (
    echo.
    echo Administrator access was not granted. SecLite was not installed.
    pause
    exit /b 1
)
exit /b 0

:elevated
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Install.ps1"
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" (
    echo.
    echo Setup failed. No changes were made beyond any files already copied.
    pause
)
exit /b %RC%
