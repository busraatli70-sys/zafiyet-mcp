"""CISA Known Exploited Vulnerabilities (KEV) kataloğu: indirme ve 6 saatlik önbellek."""
from __future__ import annotations

import logging
import time
from datetime import date, timedelta

import httpx

from .db import DB

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# CISA'nın GitHub'daki resmi kopyası; cisa.gov bot korumasıyla 403 verirse kullanılır.
KEV_YEDEK_URL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
TARAYICI_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
               "(KHTML, like Gecko) Chrome/131.0 Safari/537.36")
KEV_SURESI = 6 * 3600
ONBELLEK_ANAHTARI = "kev_katalog"

log = logging.getLogger(__name__)


class KEV:
    def __init__(self, db: DB, istemci: httpx.Client | None = None):
        self.db = db
        self.istemci = istemci or httpx.Client(
            timeout=60, follow_redirects=True,
            headers={"User-Agent": TARAYICI_UA, "Accept": "application/json"})
        self._ham: dict | None = None
        self._sozluk: dict[str, dict] = {}
        self._yukleme = 0.0
        self.eski_veri = False   # İndirme başarısız olup eski önbellek kullanıldıysa True

    def _indir(self) -> dict:
        son_hata = None
        for url in (KEV_URL, KEV_YEDEK_URL):
            try:
                r = self.istemci.get(url)
                r.raise_for_status()
                veri = r.json()
                if "vulnerabilities" in veri:
                    return veri
            except (httpx.HTTPError, ValueError) as e:
                log.warning("KEV kaynağı başarısız (%s): %s", url, e)
                son_hata = e
        raise httpx.HTTPError(f"KEV kaynaklarına ulaşılamadı: {son_hata}")

    def katalog(self, zorla: bool = False) -> dict[str, dict]:
        """{CVE: kayıt} sözlüğü. 6 saatten eskiyse yeniler; ağ yoksa eski önbelleği kullanır."""
        if not zorla and self._ham is not None and time.time() - self._yukleme < KEV_SURESI:
            return self._sozluk

        ham = None if zorla else self.db.onbellek_al(ONBELLEK_ANAHTARI, KEV_SURESI)
        self.eski_veri = False
        if ham is None:
            try:
                ham = self._indir()
                self.db.onbellek_yaz(ONBELLEK_ANAHTARI, ham)
            except (httpx.HTTPError, ValueError) as e:
                ham = self.db.onbellek_al(ONBELLEK_ANAHTARI, None)
                if ham is None:
                    raise RuntimeError(f"CISA KEV listesi indirilemedi ve önbellek boş: {e}") from e
                log.warning("KEV indirilemedi (%s); eski önbellek kullanılıyor", e)
                self.eski_veri = True

        self._ham = ham
        self._sozluk = {v["cveID"]: v for v in ham.get("vulnerabilities", [])}
        self._yukleme = time.time()
        return self._sozluk

    def bul(self, cve_id: str) -> dict | None:
        return self.katalog().get(cve_id.upper())

    def bilgi(self) -> dict:
        self.katalog()
        return {
            "katalog_surumu": self._ham.get("catalogVersion"),
            "yayin_tarihi": self._ham.get("dateReleased"),
            "kayit_sayisi": len(self._sozluk),
            "eski_onbellek_kullaniliyor": self.eski_veri,
        }

    def son_eklenenler(self, urun: str = "", gun: int = 30) -> list[dict]:
        sinir = (date.today() - timedelta(days=max(1, int(gun)))).isoformat()
        urun = urun.strip().lower()
        sonuc = []
        for kayit in self.katalog().values():
            if kayit.get("dateAdded", "") < sinir:
                continue
            metin = f"{kayit.get('vendorProject', '')} {kayit.get('product', '')}".lower()
            if urun and urun not in metin:
                continue
            sonuc.append(kayit)
        sonuc.sort(key=lambda k: k.get("dateAdded", ""), reverse=True)
        return sonuc
