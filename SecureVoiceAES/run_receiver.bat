@echo off
REM ===== LAPTOP B : RECEIVER =====
REM Double-click this on the RECEIVER laptop.
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (set "PY=.venv\Scripts\python.exe") else (set "PY=python")
echo Starting RECEIVER (listening on 0.0.0.0:12357) ...
echo In the window: type the shared passphrase, then click "Start listening".
echo.
"%PY%" receiver_app.py
echo.
echo (Receiver window closed.)
pause
