@echo off
REM ===== ALL THREE ON ONE LAPTOP  (SecureVoice - 3 layers: Affine+DES+AES) =====
REM Opens Sender + MITM + Receiver on THIS machine and auto-connects them.
REM   - Normal mode (default): fingerprints pinned, every MITM attack is rejected.
REM   - Insider mode: pass the word  insider  ->  run_all.bat insider
REM     (no pinning + RSA key substitution, so CUT + voice impersonation succeed)
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (set "PY=.venv\Scripts\python.exe") else (set "PY=python")
echo Opening all 3 windows (Sender / MITM / Receiver) on this laptop ...
echo Look for SECURE in the Sender and Receiver windows.
echo.
"%PY%" run_local_demo.py %1
echo.
echo (Demo ended.)
pause
