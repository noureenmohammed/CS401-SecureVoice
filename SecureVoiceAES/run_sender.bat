@echo off
REM ===== LAPTOP A : SENDER =====
REM Double-click this on the SENDER laptop.
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (set "PY=.venv\Scripts\python.exe") else (set "PY=python")
echo Starting SENDER ...
echo In the window:
echo   - Receiver IP = the MITM laptop's IP (Laptop C)   [NOT the receiver!]
echo   - Port = 12357
echo   - type the SAME shared passphrase as the receiver
echo   - click "Connect"   (both windows must show SECURE)
echo.
"%PY%" sender_app.py
echo.
echo (Sender window closed.)
pause
