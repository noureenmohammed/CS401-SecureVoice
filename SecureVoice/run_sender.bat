@echo off
REM ===== LAPTOP A : SENDER  (SecureVoice - 3 layers: Affine+DES+AES) =====
REM Double-click this on the SENDER laptop.
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (set "PY=.venv\Scripts\python.exe") else (set "PY=python")
echo Starting SENDER ...
echo In the window:
echo   - Receiver IP = the MITM laptop's IP (Laptop C)   [NOT the receiver!]
echo   - Port = 12347
echo   - paste the RECEIVER's fingerprint into "Peer fingerprint"
echo   - keep all 3 layers + HMAC ticked, then click "Connect"
echo   - both windows must show SECURE
echo.
"%PY%" sender_app.py
echo.
echo (Sender window closed.)
pause
