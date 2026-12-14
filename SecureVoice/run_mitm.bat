@echo off
REM ===== LAPTOP C : MITM  (SecureVoice - 3 layers: Affine+DES+AES) =====
REM Double-click this on the MITM laptop.
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (set "PY=.venv\Scripts\python.exe") else (set "PY=python")
echo Starting MITM ...
echo In the window:
echo   - Listen port = 12347  (the Sender connects HERE)
echo   - Receiver IP = the RECEIVER laptop's IP (Laptop B)
echo   - Receiver port = 12347
echo   - click "Start intercepting"
echo   - RSA key substitution: leave OFF for the normal demo
echo.
"%PY%" mitm_app.py
echo.
echo (MITM window closed.)
pause
