@echo off
cd /d "%~dp0"
echo Stopping server AND closing browser windows we started...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0stop-slice.ps1" -Browsers %*
