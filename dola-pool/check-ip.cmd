@echo off
cd /d "%~dp0"
if not exist "%~dp0.venv\Scripts\python.exe" (
  echo .venv not found -- run start.cmd first.
  echo.
  pause
  exit /b 1
)
echo === dola CK health check (this is the "did the IP change break it?" test) ===
"%~dp0.venv\Scripts\python.exe" "%~dp0probe_dola_ck.py"
echo.
pause
