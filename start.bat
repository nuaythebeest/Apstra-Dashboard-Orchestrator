@echo off
REM ============================================================
REM  Apstra Lab Monitor - start script for Windows 11
REM  Double-click to run. (Run install.bat once first.)
REM ============================================================
setlocal
cd /d "%~dp0"

REM Auto-install on first run if the venv is missing.
if not exist ".venv\Scripts\python.exe" (
  echo ==^> First run detected - running installer...
  call install.bat
)

if not exist "pods.yaml" (
  echo !! pods.yaml not found. Create it from the template, then edit:
  echo      copy pods.yaml.example pods.yaml
  echo      notepad pods.yaml
  pause
  exit /b 1
)

if "%PORT%"=="" set PORT=8080

echo.
echo   Apstra Lab Monitor
echo   Dashboard -^> http://localhost:%PORT%
echo   Close this window (or press CTRL+C) to stop.
echo.

start "" "http://localhost:%PORT%"
".venv\Scripts\python.exe" app.py
