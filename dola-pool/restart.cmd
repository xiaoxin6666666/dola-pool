@echo off
cd /d "%~dp0"
echo === restart the server ===
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0restart-slice.ps1"
echo.
pause
