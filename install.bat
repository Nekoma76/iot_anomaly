@echo off
cd /d "%~dp0"
python -m pip install -r requirements.txt
echo.
echo Done. Now double-click run_app.bat
pause
