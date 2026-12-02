@echo off
cd /d "%~dp0"
python app.py
if errorlevel 1 (
  echo.
  echo Error. First run install.bat
  pause
)
