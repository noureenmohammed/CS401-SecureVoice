@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Virtual environment not found - running install.bat first ...
  call install.bat
)
echo Starting the local 3-window demo (Receiver + MITM + Sender) ...
echo   ( tip: run_demo.bat insider   to try CUT and voice impersonation )
echo.
".venv\Scripts\python.exe" run_local_demo.py %1
