@echo off
REM ============================================================
REM  Apstra Lab Monitor - one-time installer for Windows 11
REM  Double-click this file once. Then double-click start.bat.
REM ============================================================
setlocal
cd /d "%~dp0"

echo ==^> Apstra Lab Monitor installer (Windows)
echo.

REM 1. Find Python via the "py" launcher; install with winget if missing.
where py >nul 2>&1
if errorlevel 1 (
  echo ==^> Python not found. Installing with winget...
  winget install -e --id Python.Python.3.12 --accept-source-agreements --accept-package-agreements
  echo.
  echo ==^> Python installed. Please CLOSE this window and run install.bat again.
  pause
  exit /b 0
)

REM 2. Create the virtual environment.
if not exist ".venv" (
  echo ==^> Creating virtual environment (.venv)...
  py -3 -m venv .venv
)

REM 3. Install Python packages into the venv.
echo ==^> Installing Python packages...
".venv\Scripts\python.exe" -m pip install --upgrade pip -q
".venv\Scripts\python.exe" -m pip install -r requirements.txt -q

REM 4. First-run config.
if not exist "pods.yaml" (
  echo ==^> Creating pods.yaml from template...
  copy /y pods.yaml.example pods.yaml >nul
  echo     ^>^>^> EDIT pods.yaml with your Apstra address + login before starting. ^<^<^<
)

echo.
echo ==^> Install complete.
echo     1. Edit your PODs:   notepad pods.yaml
echo     2. Start the app:    double-click start.bat
echo     3. Open in browser:  http://localhost:8080
echo.
pause
