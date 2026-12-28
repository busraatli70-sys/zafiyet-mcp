@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo Bildirim demosu: eski bir Django acigi "yeni" gibi isleniyor...
.venv\Scripts\python.exe watcher.py --test CVE-2022-34265 --tekrar-gonder
echo.
echo Telefona (Telegram) ya da ekranin sag altina (masaustu) bildirim gelmis olmali.
pause
