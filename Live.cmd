@echo off
setlocal EnableExtensions
cd /d "%~dp0"

rem Scan once, open the report, then keep a one-second telemetry feed running.
rem The feed updates the dashboard whether or not the report page is open.
call "%~dp0Run.cmd" -Live -Open
if errorlevel 1 pause
