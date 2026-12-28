@echo off
chcp 65001 >nul
cd /d "%~dp0"
.venv\Scripts\python.exe claude_ayarla.py
echo.
echo Simdi Claudeu tamamen kapatip yeniden ac.
pause
