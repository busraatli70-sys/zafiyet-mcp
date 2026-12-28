"""Claude Desktop ayar dosyasına 'zafiyet' sunucusunu ekler. Diğer ayarlara dokunmaz,
önce yedek alır. kur.bat / ayarla.bat bunu sanal ortamın python'uyla çalıştırır."""
import glob
import json
import os
import shutil
import sys
from pathlib import Path

PROJE = Path(__file__).resolve().parent
SUNUCU = {"command": sys.executable, "args": [str(PROJE / "server.py")]}

yerel = os.environ.get("LOCALAPPDATA", "")
# Yeni Claude Desktop sürümleri ayarı burada tutar:
dosyalar = [Path(p) for p in glob.glob(os.path.join(yerel, "Claude-Data", "*", "claude_desktop_config.json"))]
# Eski / Store sürümleri:
dosyalar += [Path(p) for p in glob.glob(os.path.join(
    yerel, "Packages", "Claude_*", "LocalCache", "Roaming", "Claude", "claude_desktop_config.json"))]
eski = Path(os.environ.get("APPDATA", "")) / "Claude" / "claude_desktop_config.json"
if eski.exists():
    dosyalar.append(eski)

if not dosyalar:
    print("Claude ayar dosyası bulunamadı. Claude'da Ayarlar > Masaüstü uygulaması > Uzantılar >"
          " 'Yapılandırmayı düzenle'ye bir kez basıp tekrar deneyin.")
    sys.exit(1)

hata = False
for dosya in dosyalar:
    try:
        metin = dosya.read_text(encoding="utf-8").strip()
        ayar = json.loads(metin) if metin else {}
    except json.JSONDecodeError as e:
        print(f"ATLANDI (dosya bozuk, dokunulmadı): {dosya}\n  {e}")
        hata = True
        continue
    shutil.copy(dosya, dosya.with_name(dosya.name + ".yedek"))
    ayar.setdefault("mcpServers", {})["zafiyet"] = SUNUCU
    dosya.write_text(json.dumps(ayar, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Eklendi: {dosya}")

sys.exit(1 if hata else 0)
