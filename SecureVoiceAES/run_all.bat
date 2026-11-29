@echo off
REM ===== ALL THREE ON ONE LAPTOP (quick local demo) =====
REM Opens Sender + MITM + Receiver on THIS machine and auto-connects them.
REM Shared passphrase used automatically: demo-pass-123
REM   - Normal mode (default): every MITM attack is rejected.
REM   - Insider mode: pass the word  insider  -> run_all.bat insider
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (set "PY=.venv\Scripts\python.exe") else (set "PY=python")
echo Opening all 3 windows (Sender / MITM / Receiver) on this laptop ...
echo Look for SECURE in the Sender and Receiver windows.
echo.
"%PY%" run_local_demo.py %1
echo.
echo (Demo ended.)
pause
