@echo off
cd /d "%~dp0"
echo === first-time setup + start server ===
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run-slice.ps1"
echo.
pause
