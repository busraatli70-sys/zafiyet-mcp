"""Bildirim gönderme: önce Telegram, olmazsa masaüstü bildirimi (plyer)."""
from __future__ import annotations

import logging
import os

import httpx

log = logging.getLogger(__name__)


def telegram_gonder(mesaj: str) -> bool:
    token = os.environ.get("TELEGRAM_TOKEN")
    chat_id = os.environ.get("TELEGRAM_CHAT_ID")
    if not token or not chat_id:
        return False
    try:
        r = httpx.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            data={"chat_id": chat_id, "text": mesaj, "disable_web_page_preview": "true"},
            timeout=20,
        )
        if r.status_code != 200:
            # Token'ı loglamamak için yalnızca durum kodunu yazıyoruz.
            log.error("Telegram HTTP %s döndü", r.status_code)
            return False
        return True
    except httpx.HTTPError as e:
        log.error("Telegram'a ulaşılamadı: %s", type(e).__name__)
        return False


def masaustu_gonder(mesaj: str) -> bool:
    try:
        from plyer import notification
        notification.notify(title="Zafiyet Asistanı", message=mesaj[:250], timeout=15)
        return True
    except Exception as e:  # plyer platforma göre farklı hatalar atabilir
        log.error("Masaüstü bildirimi gönderilemedi: %s", e)
        return False


def bildir(mesaj: str) -> bool:
    if telegram_gonder(mesaj):
        return True
    log.warning("Telegram kullanılamadı, masaüstü bildirimi deneniyor")
    return masaustu_gonder(mesaj)
