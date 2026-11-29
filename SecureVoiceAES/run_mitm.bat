@echo off
REM ===== LAPTOP C : MITM (attacker / relay) =====
REM Double-click this on the MITM laptop.
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (set "PY=.venv\Scripts\python.exe") else (set "PY=python")
echo Starting MITM ...
echo In the window:
echo   - Listen port = 12357  (the Sender connects HERE)
echo   - Receiver IP = the RECEIVER laptop's IP (Laptop B)
echo   - Receiver port = 12357
echo   - leave "Passphrase (INSIDER only)" EMPTY for the normal demo
echo   - click "Start intercepting"
echo.
"%PY%" mitm_app.py
echo.
echo (MITM window closed.)
pause
