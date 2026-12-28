@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo Zafiyet izleyicisi calisiyor. NVD saatte bir, CISA 6 saatte bir kontrol edilir.
echo Kapatmak icin bu pencereyi kapatin.
echo.
.venv\Scripts\python.exe watcher.py
pause
