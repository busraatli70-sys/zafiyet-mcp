"""İnternet gerektirmeyen birim testleri. Çalıştırma: pytest"""
import time

import pytest
from packaging.version import Version

import watcher
from zafiyet import tarama
from zafiyet.db import DB
from zafiyet.nvd import HizSinirlayici, ciddiyet_normalle, cvss_cikar, ingilizce_aciklama
from zafiyet.oncelik import oncelik

DJANGO = "cpe:2.3:a:djangoproject:django"


def sahte_cve(cve_id="CVE-2099-0001", eslesmeler=None, metrik=None, aciklama="SQL injection in Django ORM"):
    return {
        "id": cve_id,
        "published": "2099-01-01T00:00:00.000",
        "descriptions": [{"lang": "es", "value": "..."}, {"lang": "en", "value": aciklama}],
        "metrics": metrik if metrik is not None else {
            "cvssMetricV31": [{"type": "Primary", "source": "nvd@nist.gov",
                               "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]
        },
        "configurations": [{"nodes": [{"cpeMatch": eslesmeler or []}]}],
    }


def aralik(baslangic=None, bitis_haric=None, bitis_dahil=None, urun=DJANGO, savunmasiz=True):
    m = {"vulnerable": savunmasiz, "criteria": f"{urun}:*:*:*:*:*:*:*:*"}
    if baslangic:
        m["versionStartIncluding"] = baslangic
    if bitis_haric:
        m["versionEndExcluding"] = bitis_haric
    if bitis_dahil:
        m["versionEndIncluding"] = bitis_dahil
    return m


@pytest.fixture
def db(tmp_path):
    return DB(tmp_path / "test.db")


# ---------- CVSS ----------

def test_cvss_v31():
    c = cvss_cikar(sahte_cve())
    assert (c["puan"], c["ciddiyet"], c["surum"]) == (9.8, "CRITICAL", "3.1")


def test_cvss_v4_once_gelir_ve_primary_tercih_edilir():
    metrik = {
        "cvssMetricV40": [
            {"type": "Secondary", "cvssData": {"baseScore": 6.0, "baseSeverity": "MEDIUM"}},
            {"type": "Primary", "cvssData": {"baseScore": 8.7, "baseSeverity": "HIGH"}},
        ],
        "cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}],
    }
    c = cvss_cikar(sahte_cve(metrik=metrik))
    assert (c["puan"], c["surum"]) == (8.7, "4.0")


def test_cvss_v2_ciddiyet_metrik_icinde():
    metrik = {"cvssMetricV2": [{"type": "Primary", "baseSeverity": "HIGH",
                                "cvssData": {"baseScore": 7.5}}]}
    c = cvss_cikar(sahte_cve(metrik=metrik))
    assert (c["puan"], c["ciddiyet"], c["surum"]) == (7.5, "HIGH", "2.0")


def test_cvss_yok():
    assert cvss_cikar(sahte_cve(metrik={}))["puan"] is None


def test_ingilizce_aciklama_yoksa_cokmez():
    assert ingilizce_aciklama({"descriptions": []}) == ""
    assert ingilizce_aciklama({"descriptions": [{"lang": "es", "value": "hola"}]}) == "hola"


def test_ciddiyet_turkce():
    assert ciddiyet_normalle("Kritik") == "CRITICAL"
    assert ciddiyet_normalle("yüksek") == "HIGH"
    with pytest.raises(ValueError):
        ciddiyet_normalle("çok kötü")


# ---------- requirements ve sürüm aralıkları ----------

def test_requirements_okuma():
    metin = "# yorum\nDjango==3.2.0  # web\nnumpy>=1.20\n-r diger.txt\nPyYAML===5.3\nflask==2.*\n"
    p = {x["ad"]: x for x in tarama.requirements_oku(metin)}
    assert p["django"]["surum"] == "3.2.0"
    assert p["numpy"]["surum"] is None
    assert p["pyyaml"]["surum"] == "5.3"
    assert p["flask"]["surum"] is None  # joker sürüm sabit sayılmaz
    assert "diger.txt" not in str(p)


@pytest.mark.parametrize("kurulu,beklenen", [
    ("3.1.9", False), ("3.2.0", True), ("3.2.14", True), ("3.2.15", False), ("4.0", False),
])
def test_surum_araligi(kurulu, beklenen):
    m = aralik(baslangic="3.2", bitis_haric="3.2.15")
    assert tarama.eslesme_etkiliyor_mu(m, "djangoproject", "django", Version(kurulu)) is beklenen


def test_belirli_surum_ve_savunmasiz_olmayan():
    m = {"vulnerable": True, "criteria": f"{DJANGO}:3.2.1:*:*:*:*:*:*:*"}
    assert tarama.eslesme_etkiliyor_mu(m, "djangoproject", "django", Version("3.2.1"))
    assert not tarama.eslesme_etkiliyor_mu(m, "djangoproject", "django", Version("3.2.2"))
    m2 = aralik(bitis_haric="9.9", savunmasiz=False)
    assert not tarama.eslesme_etkiliyor_mu(m2, "djangoproject", "django", Version("1.0"))


def test_baska_urun_eslesmez():
    m = aralik(bitis_haric="9.9", urun="cpe:2.3:a:palletsprojects:flask")
    assert not tarama.eslesme_etkiliyor_mu(m, "djangoproject", "django", Version("1.0"))


def test_duzeltilen_surum():
    cve = sahte_cve(eslesmeler=[aralik("3.2", "3.2.15"), aralik("4.0", "4.0.7")])
    etkili, duzeltilen = tarama.cve_paketi_etkiliyor(cve, DJANGO, Version("3.2.0"))
    assert etkili and duzeltilen == "3.2.15"


def test_eslesme_tablosu_gecerli():
    tablo = tarama.eslesmeleri_yukle()
    assert tablo["django"] == DJANGO
    assert all(v.startswith("cpe:2.3:a:") and len(v.split(":")) == 5 for v in tablo.values())


# ---------- öncelik ----------

def test_oncelik_kev_cvssden_once_gelir():
    orta_ama_istismar = oncelik(6.5, {"knownRansomwareCampaignUse": "Unknown"})
    kritik_ama_sessiz = oncelik(9.8, None)
    assert orta_ama_istismar["oncelik_puani"] > kritik_ama_sessiz["oncelik_puani"]
    assert oncelik(9.8, {"knownRansomwareCampaignUse": "Known"})["oncelik"] == "ACİL"
    assert oncelik(None, None)["oncelik"] == "DÜŞÜK"


# ---------- veritabanı ----------

def test_alarm_ve_tekrar_engelleme(db):
    aid = db.alarm_ekle("django", DJANGO, "HIGH")
    assert db.alarmlar()[0]["urun"] == "django"
    assert not db.gonderildi_mi(aid, "CVE-1", "nvd")
    db.gonderildi_isaretle(aid, "CVE-1", "nvd")
    assert db.gonderildi_mi(aid, "CVE-1", "nvd")
    assert db.alarm_sil(aid) and not db.alarm_sil(aid)


def test_onbellek_suresi(db):
    db.onbellek_yaz("x", {"a": 1})
    assert db.onbellek_al("x", 60) == {"a": 1}
    db.con.execute("UPDATE onbellek SET zaman = zaman - 100")
    assert db.onbellek_al("x", 60) is None
    assert db.onbellek_al("x", None) == {"a": 1}  # ağ yokken eski veri


# ---------- hız sınırı ----------

def test_hiz_sinirlayici_bekletir():
    s = HizSinirlayici(2, 0.3)
    t0 = time.monotonic()
    for _ in range(3):
        s.bekle()
    assert time.monotonic() - t0 >= 0.3


# ---------- izleyici ----------

class SahteKEV:
    def __init__(self, kayitlar=None):
        self.kayitlar = kayitlar or {}

    def bul(self, cve_id):
        return self.kayitlar.get(cve_id)


def test_izleyici_eslesme_ve_tekrar_yok(db, monkeypatch):
    gidenler = []
    monkeypatch.setattr(watcher, "bildir", lambda m: gidenler.append(m) or True)
    db.alarm_ekle("django", DJANGO, "HIGH")
    cve = sahte_cve(eslesmeler=[aralik(bitis_haric="5.0")])
    alarmlar = db.alarmlar()
    assert watcher.cve_isle(db, SahteKEV(), cve, alarmlar) == 1
    assert watcher.cve_isle(db, SahteKEV(), cve, alarmlar) == 0   # aynı CVE ikinci kez gitmez
    assert "KRİTİK" in gidenler[0] and "CVE-2099-0001" in gidenler[0]


def test_izleyici_ciddiyet_esigi(db, monkeypatch):
    monkeypatch.setattr(watcher, "bildir", lambda m: True)
    db.alarm_ekle("django", DJANGO, "CRITICAL")
    metrik = {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}]}
    cve = sahte_cve(eslesmeler=[aralik(bitis_haric="5.0")], metrik=metrik)
    assert watcher.cve_isle(db, SahteKEV(), cve, db.alarmlar()) == 0


def test_izleyici_analiz_edilmemis_kayitta_aciklamaya_bakar(db, monkeypatch):
    monkeypatch.setattr(watcher, "bildir", lambda m: True)
    db.alarm_ekle("django", DJANGO, "HIGH")
    cve = sahte_cve(eslesmeler=[])     # NVD henüz CPE eklememiş
    cve["configurations"] = []
    assert watcher.cve_isle(db, SahteKEV(), cve, db.alarmlar()) == 1
    baska = sahte_cve("CVE-2099-0002", aciklama="Bug in nginx")
    baska["configurations"] = []
    assert watcher.cve_isle(db, SahteKEV(), baska, db.alarmlar()) == 0


def test_kev_eslesmesi():
    alarm = {"urun": "Chrome", "cpe": None}
    assert watcher.kev_eslesiyor_mu(alarm, {"vendorProject": "Google", "product": "Chromium V8"}) is False
    assert watcher.kev_eslesiyor_mu({"urun": "chromium", "cpe": None},
                                    {"vendorProject": "Google", "product": "Chromium V8"})


# ---------- sunucu tool'ları (sahte NVD/KEV ile, uçtan uca) ----------

class SahteNVD:
    def __init__(self, urun_kayitlari, tekiller=None):
        self.urun_kayitlari = urun_kayitlari
        self.tekiller = tekiller or {}

    def urune_gore(self, cpe):
        return self.urun_kayitlari.get(cpe, [])

    def cve_getir(self, cve_id, onbellek=True):
        return self.tekiller.get(cve_id.upper())


def test_bagimlilik_tara_ornek_dosya(db, monkeypatch):
    import server
    from pathlib import Path
    kev = SahteKEV({"CVE-2099-0001": {"knownRansomwareCampaignUse": "Known"}})
    nvd = SahteNVD({
        DJANGO: [sahte_cve("CVE-2099-0001", [aralik("3.2", "3.2.15")]),
                 sahte_cve("CVE-2099-0003", [aralik("4.0", "4.0.7")])],   # 3.2.0'ı etkilemez
    })
    monkeypatch.setattr(server, "servisler", lambda: (db, nvd, kev))
    ornek = Path(__file__).resolve().parent.parent / "ornek" / "requirements.txt"
    r = server.bagimlilik_tara(str(ornek))
    assert "hata" not in r, r
    assert r["ozet"]["acik_bulunan_paket"] == 1
    django = r["bulgular"][0]
    assert django["paket"] == "django" and django["acik_sayisi"] == 1
    assert django["onerilen_en_dusuk_surum"] == "3.2.15"
    assert django["en_yuksek_oncelik"] == "ACİL"
    assert {k["paket"] for k in r["kapsam_disi"]} == {"colorama"}
    assert r["surumu_sabit_olmayan"][0]["paket"] == "numpy"


def test_cve_detay_bulunamayan_uydurmaz(db, monkeypatch):
    import server
    monkeypatch.setattr(server, "servisler", lambda: (db, SahteNVD({}), SahteKEV()))
    assert "bulunamadı" in server.cve_detay("CVE-2099-9999")["hata"]


def test_tarama_sadece_txt(db, monkeypatch, tmp_path):
    import server
    monkeypatch.setattr(server, "servisler", lambda: (db, SahteNVD({}), SahteKEV()))
    gizli = tmp_path / "gizli.env"
    gizli.write_text("TOKEN=x")
    assert "hata" in server.bagimlilik_tara(str(gizli))
