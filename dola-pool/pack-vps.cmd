@echo off
cd /d "%~dp0"
echo ==== CHECK FRONTEND JS ====
"%~dp0.venv\Scripts\python.exe" "%~dp0.tmp\check_index_js3.py"
if errorlevel 1 goto checkfail
echo.
echo ==== CHECK PATCH ====
"%~dp0.venv\Scripts\python.exe" "%~dp0check_patch.py"
if errorlevel 1 goto checkfail
echo.
echo ==== RESTART ====
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0restart-slice.ps1"
echo.
echo ==== PACK ====
"%~dp0.venv\Scripts\python.exe" "%~dp0pack_for_vps.py" --with-ck
echo.
echo ==== DONE ====
goto :eof

:checkfail
echo.
echo ***************************************************************
echo  GATE FAILED (or the checker itself crashed).
echo  -^> NO restart, NO packaging. Fix it and run again.
echo  (Before 2026-10-02 this script ignored the exit code, so a
echo   crashed checker still produced a package. Not any more.)
echo ***************************************************************
exit /b 1
