@echo off
setlocal EnableExtensions
cd /d "%~dp0"
title SecLite

rem Admin access is what unlocks the full device diagnostics. If the user declines
rem the UAC prompt, fall back to a standard-user scan instead of failing.
fltmc >nul 2>&1
if not errorlevel 1 goto run
if defined SECLITE_NO_ELEVATE goto run

set "SELFPATH=%~f0"
set "SELFARGS=%*"
echo.
echo SecLite needs administrator access to read the full device diagnostics.
echo Requesting elevation...
powershell -NoProfile -ExecutionPolicy Bypass -Command "try { if ($env:SELFARGS) { Start-Process -FilePath $env:SELFPATH -ArgumentList $env:SELFARGS -Verb RunAs -ErrorAction Stop } else { Start-Process -FilePath $env:SELFPATH -Verb RunAs -ErrorAction Stop }; exit 0 } catch { exit 1 }"
if not errorlevel 1 exit /b 0

echo.
echo Administrator access was not granted. Continuing with limited diagnostics.
echo Set SECLITE_NO_ELEVATE=1 before launching to skip this prompt.
echo.
timeout /t 3 /nobreak >nul

:run
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0SecLite.ps1" %*
if "%~1"=="" pause
