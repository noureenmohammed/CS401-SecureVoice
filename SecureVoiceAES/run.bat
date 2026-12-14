@echo off
REM ===== SecureVoiceAES - ONE launcher, pick your role =====
REM Double-click this on ANY laptop, then choose Sender / Receiver / MITM.
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (set "PY=.venv\Scripts\python.exe") else (set "PY=python")
"%PY%" launcher.py
