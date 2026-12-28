"""SQLite katmanı: önbellek, alarmlar, gönderilen bildirimler ve küçük ayarlar.

server.py ve watcher.py aynı veritabanı dosyasını kullanır. WAL kipi sayesinde
biri yazarken diğeri okuyabilir.
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path

PROJE_KOKU = Path(__file__).resolve().parent.parent
VARSAYILAN_YOL = PROJE_KOKU / "zafiyet.db"

SEMA = """
CREATE TABLE IF NOT EXISTS onbellek (
    anahtar TEXT PRIMARY KEY,
    deger   TEXT NOT NULL,
    zaman   REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS alarmlar (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    urun          TEXT NOT NULL,
    cpe           TEXT,
    min_ciddiyet  TEXT NOT NULL,
    olusturma     TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS gonderilenler (
    alarm_id INTEGER NOT NULL,
    cve_id   TEXT NOT NULL,
    tur      TEXT NOT NULL,
    zaman    TEXT NOT NULL,
    PRIMARY KEY (alarm_id, cve_id, tur)
);
CREATE TABLE IF NOT EXISTS meta (
    anahtar TEXT PRIMARY KEY,
    deger   TEXT
);
"""


def _simdi() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class DB:
    def __init__(self, yol: str | Path | None = None):
        self.yol = Path(yol or os.environ.get("ZAFIYET_DB") or VARSAYILAN_YOL)
        self.con = sqlite3.connect(self.yol, timeout=15, check_same_thread=False)
        self.con.row_factory = sqlite3.Row
        self.con.execute("PRAGMA journal_mode=WAL")
        self.con.executescript(SEMA)
        self.con.commit()

    # ---------- önbellek ----------
    def onbellek_al(self, anahtar: str, max_yas: float | None):
        """max_yas saniyeden yeni kayıt varsa döner. max_yas=None: yaşına bakmadan döner."""
        satir = self.con.execute(
            "SELECT deger, zaman FROM onbellek WHERE anahtar = ?", (anahtar,)
        ).fetchone()
        if satir is None:
            return None
        if max_yas is not None and time.time() - satir["zaman"] > max_yas:
            return None
        return json.loads(satir["deger"])

    def onbellek_zamani(self, anahtar: str) -> float | None:
        satir = self.con.execute(
            "SELECT zaman FROM onbellek WHERE anahtar = ?", (anahtar,)
        ).fetchone()
        return satir["zaman"] if satir else None

    def onbellek_yaz(self, anahtar: str, deger) -> None:
        self.con.execute(
            "INSERT OR REPLACE INTO onbellek (anahtar, deger, zaman) VALUES (?, ?, ?)",
            (anahtar, json.dumps(deger, ensure_ascii=False), time.time()),
        )
        self.con.commit()

    # ---------- alarmlar ----------
    def alarm_ekle(self, urun: str, cpe: str | None, min_ciddiyet: str) -> int:
        imlec = self.con.execute(
            "INSERT INTO alarmlar (urun, cpe, min_ciddiyet, olusturma) VALUES (?, ?, ?, ?)",
            (urun, cpe, min_ciddiyet, _simdi()),
        )
        self.con.commit()
        return imlec.lastrowid

    def alarmlar(self) -> list[dict]:
        return [dict(s) for s in self.con.execute("SELECT * FROM alarmlar ORDER BY id")]

    def alarm_sil(self, alarm_id: int) -> bool:
        imlec = self.con.execute("DELETE FROM alarmlar WHERE id = ?", (alarm_id,))
        self.con.execute("DELETE FROM gonderilenler WHERE alarm_id = ?", (alarm_id,))
        self.con.commit()
        return imlec.rowcount > 0

    # ---------- gönderilen bildirimler ----------
    def gonderildi_mi(self, alarm_id: int, cve_id: str, tur: str) -> bool:
        return self.con.execute(
            "SELECT 1 FROM gonderilenler WHERE alarm_id = ? AND cve_id = ? AND tur = ?",
            (alarm_id, cve_id, tur),
        ).fetchone() is not None

    def gonderildi_isaretle(self, alarm_id: int, cve_id: str, tur: str) -> None:
        self.con.execute(
            "INSERT OR REPLACE INTO gonderilenler (alarm_id, cve_id, tur, zaman) VALUES (?, ?, ?, ?)",
            (alarm_id, cve_id, tur, _simdi()),
        )
        self.con.commit()

    # ---------- meta ----------
    def meta_al(self, anahtar: str) -> str | None:
        satir = self.con.execute("SELECT deger FROM meta WHERE anahtar = ?", (anahtar,)).fetchone()
        return satir["deger"] if satir else None

    def meta_yaz(self, anahtar: str, deger: str) -> None:
        self.con.execute("INSERT OR REPLACE INTO meta (anahtar, deger) VALUES (?, ?)", (anahtar, deger))
        self.con.commit()
