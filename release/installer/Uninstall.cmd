@echo off
setlocal EnableExtensions
cd /d "%~dp0"

fltmc >nul 2>&1
if not errorlevel 1 goto elevated

set "SELF=%~f0"
powershell -NoProfile -ExecutionPolicy Bypass -Command "try { $p = Start-Process -FilePath $env:SELF -Verb RunAs -PassThru -Wait -ErrorAction Stop; exit $p.ExitCode } catch { exit 1 }"
exit /b %ERRORLEVEL%

:elevated
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Uninstall.ps1"
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" (
    echo.
    echo Uninstall did not complete.
    pause
)
exit /b %RC%
