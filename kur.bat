@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo [1/4] Sanal ortam olusturuluyor...
if not exist .venv\Scripts\python.exe (
  py -3 -m venv .venv 2>nul || python -m venv .venv || goto hata
)
echo [2/4] Kutuphaneler kuruluyor...
.venv\Scripts\python.exe -m pip install -q --upgrade pip
.venv\Scripts\python.exe -m pip install -r requirements.txt || goto hata
if not exist .env copy .env.example .env >nul
echo [3/4] Testler calisiyor...
.venv\Scripts\python.exe -m pytest -q || goto hata
echo [4/4] Claude Desktop ayari yapiliyor...
.venv\Scripts\python.exe claude_ayarla.py || goto hata
echo.
echo TAMAM! Simdi Claude Desktopu tamamen kapatip yeniden ac.
echo Telegram icin .env dosyasini Not Defteri ile doldur.
pause
exit /b 0
:hata
echo.
echo HATA olustu. Yukaridaki mesajin ekran goruntusunu Claudea gonder.
echo Python 3.10 veya ustu kurulu olmali: python.org/downloads (kurarken "Add to PATH" isaretle)
pause
exit /b 1
