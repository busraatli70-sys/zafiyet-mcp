"""Telegram botunu bağlar: token'ı sorar, chat ID'yi bulur, .env'e yazar, deneme mesajı gönderir.
Token yalnızca bu bilgisayardaki .env dosyasına yazılır."""
import re
import sys
import time
from pathlib import Path

import httpx

ENV = Path(__file__).resolve().parent / ".env"
API = "https://api.telegram.org/bot{token}/{metot}"


def cagir(token: str, metot: str, **veri) -> dict:
    r = httpx.post(API.format(token=token, metot=metot), data=veri, timeout=20)
    return r.json()


def env_guncelle(degerler: dict) -> None:
    satirlar = ENV.read_text(encoding="utf-8").splitlines() if ENV.exists() else []
    kalan = dict(degerler)
    yeni = []
    for s in satirlar:
        anahtar = s.split("=", 1)[0].strip()
        if anahtar in kalan:
            yeni.append(f"{anahtar}={kalan.pop(anahtar)}")
        else:
            yeni.append(s)
    yeni += [f"{k}={v}" for k, v in kalan.items()]
    ENV.write_text("\n".join(yeni) + "\n", encoding="utf-8")


def main() -> int:
    print("=== Telegram kurulumu ===\n")
    print("1) Telegram'da @BotFather'a /newbot yaz, bota ad ve 'bot' ile biten kullanici adi ver.")
    print("2) BotFather'in verdigi token'i kopyala (123456789:AAH... gibi).\n")
    girdi = input("Token'i buraya yapistir (sag tik) ve Enter'a bas: ")
    bulunan = re.search(r"\d{6,}:[A-Za-z0-9_-]{30,}", girdi)
    if not bulunan:
        print("\nYapistirilan metinde bot token'i bulunamadi.")
        print("BotFather'da botuna tikla > 'Copy' dugmesine bas, sonra burada tek bir kez sag tikla.")
        return 1
    token = bulunan.group(0)

    bilgi = cagir(token, "getMe")
    if not bilgi.get("ok"):
        print("\nTelegram bu token'i kabul etmedi. BotFather'dan dogru kopyaladigindan emin ol.")
        return 1
    kullanici = bilgi["result"]["username"]
    print(f"\nBot bulundu: @{kullanici}")
    print(f"3) Telegram'da su adresi ac:  https://t.me/{kullanici}")
    print("   (BotFather'a DEGIL, kendi botuna!) BASLAT'a bas ve 'merhaba' yaz.")
    print("   90 saniye boyunca mesajin bekleniyor...")

    chat_id = None
    for _ in range(30):
        guncel = cagir(token, "getUpdates")
        for g in reversed(guncel.get("result", [])):
            mesaj = g.get("message") or g.get("edited_message") or {}
            if mesaj.get("chat", {}).get("id"):
                chat_id = mesaj["chat"]["id"]
                break
        if chat_id:
            break
        print(".", end="", flush=True)
        time.sleep(3)
    if not chat_id:
        print("\nBota mesaj gelmedi. Bota bir mesaj yazip bu dosyayi tekrar calistir.")
        return 1

    env_guncelle({"TELEGRAM_TOKEN": token, "TELEGRAM_CHAT_ID": str(chat_id)})
    sonuc = cagir(token, "sendMessage", chat_id=chat_id,
                  text="✅ Zafiyet Asistanı bağlandı. Bildirimler buraya gelecek.")
    if sonuc.get("ok"):
        print("\nTAMAM! Telefonuna deneme mesaji gitti. Ayarlar .env dosyasina kaydedildi.")
        return 0
    print("\nAyarlar kaydedildi ama deneme mesaji gonderilemedi.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
