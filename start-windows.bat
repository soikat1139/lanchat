@echo off
setlocal
cd /d "%~dp0"

where node >nul 2>nul
if errorlevel 1 (
  echo Node.js is not installed or is not in PATH.
  echo Install the LTS version from https://nodejs.org/ then run this file again.
  start "" "https://nodejs.org/"
  pause
  exit /b 1
)

echo Starting LAN Hub...
echo Keep this window open while you use LAN Hub.
echo.
start /b cmd /c "timeout /t 2 /nobreak >nul && start "" http://localhost:3000"
node server.js
echo.
echo LAN Hub stopped.
pause
