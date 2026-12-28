@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo [1/3] Claude kapatiliyor...
taskkill /F /IM claude.exe /T >nul 2>&1
timeout /t 5 /nobreak >nul
echo [2/3] Ayar ekleniyor...
.venv\Scripts\python.exe claude_ayarla.py
echo [3/3] Claude aciliyor...
set APPID=
for /f "usebackq delims=" %%i in (`powershell -NoProfile -Command "(Get-StartApps | Where-Object { $_.Name -eq 'Claude' } | Select-Object -First 1).AppID"`) do set APPID=%%i
if defined APPID (start "" explorer.exe "shell:AppsFolder\%APPID%") else (echo Claude bulunamadi, Baslat menusunden acin.)
echo Tamam. Bu pencere 10 saniye sonra kapanacak.
timeout /t 10 >nul
