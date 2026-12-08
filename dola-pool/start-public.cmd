@echo off
cd /d "%~dp0"

rem ============================================================
rem  Expose the panel so your OWN PC's browser can reach it.
rem  The panel now has a username/password login, so no token needed.
rem  The first run prints a random password (also saved in app\auth.txt).
rem ============================================================
set SLICE_HOST=0.0.0.0

rem Optional: fix the credentials up front instead of using the random one
rem set SLICE_USER=admin
rem set SLICE_PASS=your-own-password

rem ============================================================

echo.
echo   bind host : %SLICE_HOST%
echo.
echo   On the VPS    : http://127.0.0.1:8010/
echo   From your PC  : http://YOUR-VPS-PUBLIC-IP:8010/
echo.
echo   Login: see app\auth.txt  (or set SLICE_USER / SLICE_PASS above).
echo.
echo   Remember to also open TCP 8010:
echo     netsh advfirewall firewall add rule name="dola-slice" dir=in action=allow protocol=TCP localport=8010
echo   And if this is a cloud VPS, add an inbound rule for 8010 in the
echo   provider's security group (Aliyun / Tencent / AWS console).
echo.
pause

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0restart-slice.ps1"
echo.
pause
