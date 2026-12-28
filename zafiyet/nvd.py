"""NIST NVD CVE API 2.0 istemcisi: hız sınırı, tekrar deneme, önbellek ve CVSS ayrıştırma."""
from __future__ import annotations

import logging
import os
import re
import threading
import time
from collections import deque
from datetime import datetime, timedelta, timezone

import httpx

from .db import DB

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_DESENI = re.compile(r"^CVE-\d{4}-\d{4,}$")
CVE_ONBELLEK_SURESI = 24 * 3600      # tek CVE kaydı
URUN_ONBELLEK_SURESI = 24 * 3600     # bir ürünün tüm CVE'leri (tarama için)
SAYFA_BOYUTU = 2000                  # NVD'nin izin verdiği en büyük sayfa

log = logging.getLogger(__name__)

CIDDIYET_SIRASI = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_TURKCE = {
    "dusuk": "LOW", "düşük": "LOW", "low": "LOW",
    "orta": "MEDIUM", "medium": "MEDIUM",
    "yuksek": "HIGH", "yüksek": "HIGH", "high": "HIGH",
    "kritik": "CRITICAL", "critical": "CRITICAL",
}


class NVDHatasi(Exception):
    pass


def ciddiyet_normalle(metin: str | None) -> str | None:
    """'kritik', 'Yüksek', 'HIGH' gibi girdileri NVD'nin İngilizce düzeyine çevirir."""
    if not metin:
        return None
    sonuc = _TURKCE.get(metin.strip().lower())
    if sonuc is None:
        raise ValueError(f"Geçersiz ciddiyet: {metin!r}. Düşük, Orta, Yüksek veya Kritik olmalı.")
    return sonuc


def puandan_ciddiyet(puan: float) -> str:
    if puan >= 9.0:
        return "CRITICAL"
    if puan >= 7.0:
        return "HIGH"
    if puan >= 4.0:
        return "MEDIUM"
    if puan > 0:
        return "LOW"
    return "NONE"


def cvss_cikar(cve: dict) -> dict:
    """CVE kaydından en güncel CVSS sürümünün puanını çıkarır.

    Sıra: 4.0 → 3.1 → 3.0 → 2.0. Her sürümde önce NVD'nin kendi ("Primary")
    puanı, yoksa ürünü yayımlayan kurumun ("Secondary") puanı alınır.
    CVSS 2'de baseSeverity, cvssData'nın değil metriğin kendisinin içindedir.
    """
    metrikler = cve.get("metrics") or {}
    for anahtar, surum in (
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    ):
        liste = metrikler.get(anahtar) or []
        if not liste:
            continue
        secilen = next((m for m in liste if m.get("type") == "Primary"), liste[0])
        veri = secilen.get("cvssData") or {}
        puan = veri.get("baseScore")
        ciddiyet = veri.get("baseSeverity") or secilen.get("baseSeverity")
        if ciddiyet is None and puan is not None:
            ciddiyet = puandan_ciddiyet(puan)
        return {
            "puan": puan,
            "ciddiyet": ciddiyet,
            "surum": surum,
            "vektor": veri.get("vectorString"),
            "kaynak": secilen.get("source"),
        }
    return {"puan": None, "ciddiyet": None, "surum": None, "vektor": None, "kaynak": None}


def ingilizce_aciklama(cve: dict) -> str:
    aciklamalar = cve.get("descriptions") or []
    return next(
        (d["value"] for d in aciklamalar if d.get("lang") == "en"),
        aciklamalar[0]["value"] if aciklamalar else "",
    )


def nvd_tarihi(an: datetime) -> str:
    """NVD'nin beklediği biçim: 2026-12-01T00:00:00.000 (UTC)."""
    return an.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000")


class HizSinirlayici:
    """Kayan pencere: son `pencere` saniyede en fazla `limit` istek."""

    def __init__(self, limit: int, pencere: float):
        self.limit = limit
        self.pencere = pencere
        self.zamanlar: deque[float] = deque()
        self.kilit = threading.Lock()

    def bekle(self) -> None:
        with self.kilit:
            while True:
                simdi = time.monotonic()
                while self.zamanlar and simdi - self.zamanlar[0] >= self.pencere:
                    self.zamanlar.popleft()
                if len(self.zamanlar) < self.limit:
                    self.zamanlar.append(simdi)
                    return
                time.sleep(self.pencere - (simdi - self.zamanlar[0]) + 0.05)


class NVD:
    def __init__(self, db: DB, api_anahtari: str | None = None, istemci: httpx.Client | None = None):
        self.db = db
        self.api_anahtari = api_anahtari if api_anahtari is not None else (os.environ.get("NVD_API_KEY") or None)
        # Anahtarsız: 30 sn'de 5 istek, anahtarlı: 30 sn'de 50. Bir pay bırakıyoruz.
        self.sinirlayici = HizSinirlayici(45 if self.api_anahtari else 5, 30.0)
        basliklar = {"User-Agent": "zafiyet-mcp (ogrenci projesi)"}
        if self.api_anahtari:
            basliklar["apiKey"] = self.api_anahtari   # NVD 2.0: anahtar URL'de değil başlıkta
        self.istemci = istemci or httpx.Client(timeout=60, headers=basliklar)

    # ---------- düşük seviye ----------
    def _istek(self, params: dict) -> dict:
        son_hata = None
        for deneme in range(4):
            self.sinirlayici.bekle()
            try:
                r = self.istemci.get(NVD_URL, params=params)
            except httpx.TransportError as e:
                son_hata = f"bağlantı hatası: {e}"
                time.sleep(3 * (deneme + 1))
                continue
            if r.status_code == 404:
                return {"vulnerabilities": [], "totalResults": 0}
            if r.status_code in (403, 429, 500, 502, 503, 504):
                # 403 genellikle hız sınırı aşımıdır; NVD 6 sn beklemeyi önerir.
                son_hata = f"HTTP {r.status_code}"
                log.warning("NVD %s döndü, %d. deneme", r.status_code, deneme + 1)
                time.sleep(6 * (deneme + 1))
                continue
            r.raise_for_status()
            return r.json()
        raise NVDHatasi(f"NVD'ye ulaşılamadı ({son_hata}). Biraz sonra tekrar deneyin.")

    def _sayfali(self, params: dict, en_fazla: int = SAYFA_BOYUTU) -> tuple[list[dict], int]:
        sonuc: list[dict] = []
        baslangic = 0
        toplam = 0
        while True:
            p = dict(params, resultsPerPage=min(SAYFA_BOYUTU, en_fazla - len(sonuc)), startIndex=baslangic)
            veri = self._istek(p)
            parca = [v["cve"] for v in veri.get("vulnerabilities", [])]
            # Reddedilmiş (geçersiz sayılan) kayıtları atla
            sonuc.extend(c for c in parca if c.get("vulnStatus") != "Rejected")
            toplam = veri.get("totalResults", len(sonuc))
            baslangic += len(parca)
            if not parca or baslangic >= toplam or len(sonuc) >= en_fazla:
                return sonuc, toplam

    # ---------- yüksek seviye ----------
    def cve_getir(self, cve_id: str, onbellek: bool = True) -> dict | None:
        cve_id = cve_id.strip().upper()
        if not CVE_DESENI.match(cve_id):
            raise ValueError(f"Geçersiz CVE numarası: {cve_id!r} (beklenen biçim: CVE-2021-44228)")
        anahtar = f"cve:{cve_id}"
        if onbellek:
            kayit = self.db.onbellek_al(anahtar, CVE_ONBELLEK_SURESI)
            if kayit is not None:
                return kayit
        veri = self._istek({"cveId": cve_id})
        kayitlar = veri.get("vulnerabilities") or []
        if not kayitlar:
            return None
        cve = kayitlar[0]["cve"]
        self.db.onbellek_yaz(anahtar, cve)
        return cve

    def ara(self, kelime: str = "", ciddiyet: str | None = None, gun: int = 7,
            en_fazla: int = 2000) -> tuple[list[dict], int]:
        gun = max(1, min(int(gun), 120))   # NVD tarih aralığı en fazla 120 gün olabilir
        bitis = datetime.now(timezone.utc)
        params: dict = {
            "pubStartDate": nvd_tarihi(bitis - timedelta(days=gun)),
            "pubEndDate": nvd_tarihi(bitis)
        }
        if kelime.strip():
            params["keywordSearch"] = kelime.strip()
        if ciddiyet:
            params["cvssV3Severity"] = ciddiyet
        return self._sayfali(params, en_fazla)

    def urune_gore(self, cpe_on_eki: str) -> list[dict]:
        """Bir ürünü (ör. cpe:2.3:a:djangoproject:django) etkileyen tüm CVE'ler. 24 saat önbellekli."""
        anahtar = f"urun:{cpe_on_eki}"
        kayit = self.db.onbellek_al(anahtar, URUN_ONBELLEK_SURESI)
        if kayit is not None:
            return kayit
        kayitlar, _ = self._sayfali({"virtualMatchString": cpe_on_eki}, en_fazla=10000)
        self.db.onbellek_yaz(anahtar, kayitlar)
        return kayitlar

    def son_degisenler(self, baslangic: datetime, bitis: datetime) -> list[dict]:
        """İki tarih arasında eklenen ya da güncellenen CVE'ler (izleyici için)."""
        kayitlar, _ = self._sayfali(
            {"lastModStartDate": nvd_tarihi(baslangic), "lastModEndDate": nvd_tarihi(bitis)},
            en_fazla=20000,
        )
        return kayitlar
