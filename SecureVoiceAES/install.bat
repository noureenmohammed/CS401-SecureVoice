@echo off
setlocal
cd /d "%~dp0"
echo ===================================================
echo   SecureVoiceAES - installing all requirements
echo ===================================================
echo.

REM --- find a usable Python ---
set "PYEXE="
py -3.13 --version >nul 2>nul && set "PYEXE=py -3.13"
if not defined PYEXE ( py --version >nul 2>nul && set "PYEXE=py" )
if not defined PYEXE ( python --version >nul 2>nul && set "PYEXE=python" )
if not defined PYEXE (
  echo ERROR: Python was not found.
  echo Install Python 3.11+ from https://www.python.org/downloads/
  echo and tick "Add Python to PATH" during setup, then run this file again.
  echo.
  pause
  exit /b 1
)
echo Using Python: %PYEXE%
echo.

REM --- create the virtual environment if missing ---
if not exist ".venv\Scripts\python.exe" (
  echo Creating virtual environment (.venv) ...
  %PYEXE% -m venv .venv
)
if not exist ".venv\Scripts\python.exe" (
  echo ERROR: could not create the virtual environment.
  pause
  exit /b 1
)

REM --- install the packages ---
echo Installing packages (this can take a minute) ...
".venv\Scripts\python.exe" -m pip install --upgrade pip
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 (
  echo.
  echo ERROR: installation failed. Check your internet connection and try again.
  pause
  exit /b 1
)

echo.
echo ===================================================
echo   DONE. All requirements installed.
echo   Now you can double-click  run_demo.bat
echo   or run:  .venv\Scripts\python.exe mitm_app.py
echo ===================================================
echo.
pause
