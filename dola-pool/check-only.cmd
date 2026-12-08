@echo off
cd /d "%~dp0"
echo === checking environment (python / venv / browser) ===
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run-slice.ps1" -CheckOnly
echo.
pause
