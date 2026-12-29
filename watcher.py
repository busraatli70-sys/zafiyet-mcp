"""Arka plan izleyicisi: alarmlara uyan yeni açıklar için Telegram bildirimi gönderir.

MCP sunucuları kendiliğinden mesaj gönderemez; bu yüzden alarmları bu ayrı
program takip eder. server.py ile aynı SQLite veritabanını kullanır.

Kullanım:
    python watcher.py                     # sürekli çalış (NVD saatte bir, KEV 6 saatte bir)
    python watcher.py --bir-kez           # bir tur çalış ve çık
    python watcher.py --test CVE-2021-44228 [--tekrar-gonder]   # demo: eski CVE'yi "yeni" say
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent / ".env")

from zafiyet.bildirim import bildir  # noqa: E402
from zafiyet.db import DB  # noqa: E402
from zafiyet.kev import KEV  # noqa: E402
from zafiyet.nvd import CIDDIYET_SIRASI, NVD, cvss_cikar, ingilizce_aciklama  # noqa: E402
from zafiyet.tarama import tum_cpe_eslesmeleri  # noqa: E402

NVD_ARALIGI = 3600        # saniye
KEV_ARALIGI = 6 * 3600

logging.basicConfig(stream=sys.stderr, level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("watcher")
# httpx her isteğin tam adresini log'a yazar; Telegram adresinde bot token'ı
# bulunduğu için bu satırlar kapatılır (token ekranda/projeksiyonda görünmesin).
logging.getLogger("httpx").setLevel(logging.WARNING)

CIDDIYET_TR = {"LOW": "DÜŞÜK", "MEDIUM": "ORTA", "HIGH": "YÜKSEK", "CRITICAL": "KRİTİK"}


# ---------------- eşleştirme ----------------

def _cpe_parcalari(cpe: str) -> tuple[str, str]:
    p = cpe.split(":")
    return p[3], p[4]


def nvd_eslesiyor_mu(alarm: dict, cve: dict) -> bool:
    """Alarm bu CVE'yi kapsıyor mu?

    Önce CPE'ye bakılır. Yeni CVE'ler çoğu zaman NVD tarafından henüz analiz
    edilmemiştir (configurations boştur); o durumda ürün adı açıklamada aranır.
    """
    eslesmeler = list(tum_cpe_eslesmeleri(cve))
    if alarm.get("cpe") and eslesmeler:
        uretici, urun = _cpe_parcalari(alarm["cpe"])
        return any(
            m.get("criteria", "").split(":")[3:5] == [uretici, urun] for m in eslesmeler
        )
    aranan = alarm["urun"].lower()
    if any(aranan in (m.get("criteria", "").split(":")[4:5] or [""])[0] for m in eslesmeler):
        return True
    return aranan in ingilizce_aciklama(cve).lower()


def ciddiyet_yeterli(ciddiyet: str | None, en_az: str) -> bool:
    # Puanı olmayan (henüz analiz edilmemiş) kayıt beklenir; NVD puanlayınca
    # kayıt "son değişenler" arasında yeniden görünür.
    if not ciddiyet:
        return False
    return CIDDIYET_SIRASI.get(ciddiyet.upper(), 0) >= CIDDIYET_SIRASI.get(en_az, 3)


def kev_eslesiyor_mu(alarm: dict, kayit: dict) -> bool:
    metin = f"{kayit.get('vendorProject', '')} {kayit.get('product', '')}".lower()
    adaylar = {alarm["urun"].lower()}
    if alarm.get("cpe"):
        adaylar.add(_cpe_parcalari(alarm["cpe"])[1].replace("_", " "))
    return any(a in metin for a in adaylar)


# ---------------- mesajlar ----------------

def nvd_mesaji(alarm: dict, cve: dict, kev_kaydi: dict | None, onek: str = "") -> str:
    cvss = cvss_cikar(cve)
    seviye = CIDDIYET_TR.get((cvss["ciddiyet"] or "").upper(), cvss["ciddiyet"])
    aciklama = ingilizce_aciklama(cve)
    satirlar = [
        f"{onek}⚠️ {alarm['urun']} için {seviye} açık",
        f"{cve['id']} — CVSS {cvss['puan']} (v{cvss['surum']})",
    ]
    if kev_kaydi:
        satirlar.append("🔴 CISA: gerçek saldırılarda istismar ediliyor!")
    satirlar += [
        "",
        aciklama[:300] + ("…" if len(aciklama) > 300 else ""),
        "",
        "Öneri: etkilenen sürümü kullanıyorsanız güncelleyin.",
        f"https://nvd.nist.gov/vuln/detail/{cve['id']}",
    ]
    return "\n".join(satirlar)


def kev_mesaji(alarm: dict, kayit: dict, onek: str = "") -> str:
    return "\n".join([
        f"{onek}🔴 {alarm['urun']}: aktif istismar edilen açık",
        f"{kayit['cveID']} — {kayit.get('vulnerabilityName', '')}",
        f"CISA KEV'e eklenme: {kayit.get('dateAdded')}",
        f"Fidye yazılımı kullanımı: {kayit.get('knownRansomwareCampaignUse')}",
        "",
        f"Gerekli eylem: {kayit.get('requiredAction', '')}",
        f"https://nvd.nist.gov/vuln/detail/{kayit['cveID']}",
    ])


# ---------------- işleme ----------------

def cve_isle(db: DB, kev: KEV, cve: dict, alarmlar: list[dict],
             tekrar_gonder: bool = False, onek: str = "") -> int:
    gonderilen = 0
    ciddiyet = cvss_cikar(cve)["ciddiyet"]
    for alarm in alarmlar:
        if not nvd_eslesiyor_mu(alarm, cve):
            continue
        if not ciddiyet_yeterli(ciddiyet, alarm["min_ciddiyet"]):
            continue
        if not tekrar_gonder and db.gonderildi_mi(alarm["id"], cve["id"], "nvd"):
            continue
        if bildir(nvd_mesaji(alarm, cve, kev.bul(cve["id"]), onek)):
            db.gonderildi_isaretle(alarm["id"], cve["id"], "nvd")
            gonderilen += 1
            log.info("Bildirim gönderildi: alarm %s, %s", alarm["id"], cve["id"])
    return gonderilen


def nvd_turu(db: DB, nvd: NVD, kev: KEV) -> int:
    simdi = datetime.now(timezone.utc)
    son = db.meta_al("son_nvd_kontrol")
    baslangic = datetime.fromisoformat(son) if son else simdi - timedelta(hours=1)
    baslangic = max(baslangic, simdi - timedelta(days=119))  # NVD sınırı 120 gün

    alarmlar = db.alarmlar()
    toplam = 0
    if alarmlar:
        kayitlar = nvd.son_degisenler(baslangic, simdi)
        log.info("NVD: %s – %s arasında %d kayıt değişmiş", baslangic.isoformat(timespec="minutes"),
                 simdi.isoformat(timespec="minutes"), len(kayitlar))
        for cve in kayitlar:
            toplam += cve_isle(db, kev, cve, alarmlar)
    else:
        log.info("Kurulu alarm yok, NVD sorgulanmadı")
    db.meta_yaz("son_nvd_kontrol", simdi.isoformat())
    return toplam


def kev_turu(db: DB, kev: KEV) -> int:
    katalog = kev.katalog(zorla=True)
    onceki = db.meta_al("kev_bilinen")
    db.meta_yaz("kev_bilinen", json.dumps(sorted(katalog)))
    if onceki is None:
        log.info("KEV: ilk çalıştırma, %d kayıt kaydedildi (bildirim yok)", len(katalog))
        return 0
    bilinen = set(json.loads(onceki))
    yeniler = [k for k in katalog if k not in bilinen]
    log.info("KEV: %d yeni kayıt", len(yeniler))
    gonderilen = 0
    for alarm in db.alarmlar():
        for cve_id in yeniler:
            kayit = katalog[cve_id]
            if kev_eslesiyor_mu(alarm, kayit) and not db.gonderildi_mi(alarm["id"], cve_id, "kev"):
                if bildir(kev_mesaji(alarm, kayit)):
                    db.gonderildi_isaretle(alarm["id"], cve_id, "kev")
                    gonderilen += 1
    return gonderilen


def test_modu(db: DB, nvd: NVD, kev: KEV, cve_id: str, tekrar_gonder: bool) -> None:
    alarmlar = db.alarmlar()
    if not alarmlar:
        log.error("Hiç alarm yok. Önce Claude'dan alarm kurmasını isteyin.")
        return
    cve = nvd.cve_getir(cve_id, onbellek=False)
    if cve is None:
        log.error("%s NVD'de bulunamadı", cve_id)
        return
    n = cve_isle(db, kev, cve, alarmlar, tekrar_gonder=tekrar_gonder, onek="[TEST] ")
    if n == 0:
        log.warning("Bildirim gönderilmedi: alarmlarla eşleşmedi, ciddiyet düşük "
                    "ya da daha önce gönderildi (tekrar için --tekrar-gonder).")
    else:
        log.info("%d bildirim gönderildi", n)


def main() -> None:
    ap = argparse.ArgumentParser(description="Zafiyet alarm izleyicisi")
    ap.add_argument("--bir-kez", action="store_true", help="bir tur çalış ve çık")
    ap.add_argument("--test", metavar="CVE", help="demo: verilen CVE'yi yeni çıkmış gibi işle")
    ap.add_argument("--tekrar-gonder", action="store_true", help="test modunda daha önce gönderilmiş olsa da gönder")
    args = ap.parse_args()

    db = DB()
    nvd = NVD(db)
    kev = KEV(db)

    if args.test:
        test_modu(db, nvd, kev, args.test, args.tekrar_gonder)
        return

    dongu(db, nvd, kev, args.bir_kez)


def dongu(db: DB | None = None, nvd: NVD | None = None, kev: KEV | None = None,
          bir_kez: bool = False) -> None:
    """NVD'yi ve KEV'i belirli aralıklarla kontrol eden ana döngü."""
    db = db or DB()
    nvd = nvd or NVD(db)
    kev = kev or KEV(db)
    son_kev = 0.0
    while True:
        try:
            if time.time() - son_kev >= KEV_ARALIGI:
                kev_turu(db, kev)
                son_kev = time.time()
            nvd_turu(db, nvd, kev)
        except Exception:
            log.exception("Tur başarısız; bir sonraki turda tekrar denenecek")
        if bir_kez:
            return
        time.sleep(NVD_ARALIGI)


if __name__ == "__main__":
    main()
