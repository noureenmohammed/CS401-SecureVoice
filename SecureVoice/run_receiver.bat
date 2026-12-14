@echo off
REM ===== LAPTOP B : RECEIVER  (SecureVoice - 3 layers: Affine+DES+AES) =====
REM Double-click this on the RECEIVER laptop.
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (set "PY=.venv\Scripts\python.exe") else (set "PY=python")
echo Starting RECEIVER (listening on 0.0.0.0:12347) ...
echo In the window:
echo   - click "Copy" next to "My fingerprint" and send it to the Sender
echo   - (recommended) paste the Sender's fingerprint into "Peer fingerprint"
echo   - click "Start listening"
echo.
"%PY%" receiver_app.py
echo.
echo (Receiver window closed.)
pause
