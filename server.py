"""Siber Güvenlik Zafiyet Asistanı — MCP sunucusu.

İki çalışma şekli vardır:
- Yerel (stdio): Claude Desktop bu dosyayı kendisi başlatır. `python server.py`
- Uzak (HTTP + OAuth): internette bir adreste çalışır, Claude'a "özel bağlayıcı"
  olarak link ile eklenir ve bağlanırken şifreli giriş ister.
  `python server.py --http` (veya PORT ortam değişkeni varsa kendiliğinden)

ÖNEMLİ: stdio modunda stdout MCP mesajlarına ayrılmıştır; print() kullanmayın,
log'lar stderr'e gider.
"""
from __future__ import annotations

import functools
import json
import logging
import os
import sys
import threading
from pathlib import Path

from dotenv import load_dotenv
from mcp.server.fastmcp import FastMCP

PROJE = Path(__file__).resolve().parent
load_dotenv(PROJE / ".env")

from zafiyet.db import DB  # noqa: E402
from zafiyet.kev import KEV  # noqa: E402
from zafiyet.nvd import (  # noqa: E402
    NVD, cvss_cikar, ciddiyet_normalle, ingilizce_aciklama,
)
from zafiyet.oncelik import oncelik  # noqa: E402
from zafiyet import tarama  # noqa: E402

logging.basicConfig(stream=sys.stderr, level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("zafiyet")
# httpx her isteğin tam adresini log'a yazar; Telegram adresinde bot token'ı
# bulunduğu için bu satırlar kapatılır (token ekranda/projeksiyonda görünmesin).
logging.getLogger("httpx").setLevel(logging.WARNING)

TALIMATLAR = """Bu sunucu yalnızca SAVUNMA amaçlıdır.
- Zafiyetler için istismar kodu, saldırı adımları veya PoC üretme. Bunun yerine
  etkiyi sade dille açıkla ve güncelleme/yama/geçici önlem öner.
- Bir CVE hakkında konuşmadan önce cve_detay ile veriyi getir. Tool 'bulunamadı'
  derse CVE hakkında bilgi uydurma; bulunamadığını söyle.
- Cevaplarda kaynağı belirt (NIST NVD, CISA KEV) ve NVD bağlantısını ver.
- Önceliklendirirken yalnızca CVSS'e değil, aktif istismar (KEV) bilgisine de bak.
"""

HTTP_MODU = "--http" in sys.argv or bool(os.getenv("PORT"))


def _uzak_ayarlar() -> dict:
    """Uzak mod: HTTP (Streamable HTTP) taşıması + OAuth 2.1 girişi."""
    from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions
    from mcp.server.transport_security import TransportSecuritySettings
    from zafiyet.oauth import SifreliOAuth

    port = int(os.getenv("PORT", "8000"))
    temel = (os.getenv("PUBLIC_URL") or os.getenv("RENDER_EXTERNAL_URL")
             or f"http://localhost:{port}").rstrip("/")
    sifre = os.getenv("ERISIM_SIFRESI", "")
    if len(sifre) < 8:
        sys.exit("Uzak mod için ERISIM_SIFRESI ortam değişkeni en az 8 karakter olmalı.")
    gizli = os.getenv("OAUTH_GIZLI") or ""
    if not gizli:
        import secrets
        gizli = secrets.token_hex(32)
        log.warning("OAUTH_GIZLI tanımlı değil; sunucu yeniden başlayınca yeniden giriş gerekir.")
    global saglayici
    saglayici = SifreliOAuth(temel, sifre, gizli)
    log.info("Uzak mod: %s/mcp (giriş: %s/giris)", temel, temel)
    return dict(
        host="0.0.0.0", port=port,
        auth_server_provider=saglayici,
        auth=AuthSettings(
            issuer_url=temel,
            resource_server_url=f"{temel}/mcp",
            client_registration_options=ClientRegistrationOptions(enabled=True),
            validate_token_resource=False,
        ),
        # Barındırma servisi kendi alan adını kullandığı için Host kontrolünü
        # proxy'ye bırakıyoruz; asıl koruma OAuth anahtarıdır.
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )


saglayici = None
mcp = FastMCP("zafiyet", instructions=TALIMATLAR, **(_uzak_ayarlar() if HTTP_MODU else {}))
PAKET_BASINA_EN_FAZLA = 10   # yanıtı küçük tutmak için paket başına gösterilen açık

# Nesneler ilk kullanımda oluşturulur; böylece sunucu ağ olmadan da açılır.
_db: DB | None = None
_nvd: NVD | None = None
_kev: KEV | None = None


def servisler() -> tuple[DB, NVD, KEV]:
    global _db, _nvd, _kev
    if _db is None:
        _db = DB()
        _nvd = NVD(_db)
        _kev = KEV(_db)
    return _db, _nvd, _kev


def hata_yakala(fonk):
    """Tool içindeki hataları modele anlaşılır bir mesaj olarak döndürür."""
    @functools.wraps(fonk)
    def sarmalayici(*args, **kwargs):
        try:
            return fonk(*args, **kwargs)
        except (ValueError, FileNotFoundError) as e:
            return {"hata": str(e)}
        except Exception as e:  # ağ, NVD, beklenmeyen hatalar
            log.exception("%s başarısız", fonk.__name__)
            return {"hata": f"{type(e).__name__}: {e}"}
    return sarmalayici


def nvd_linki(cve_id: str) -> str:
    return f"https://nvd.nist.gov/vuln/detail/{cve_id}"


def kev_bul(kev: KEV, cve_id: str) -> dict | None:
    """KEV'e ulaşılamazsa sonucu bozmadan None döner (uyarı log'a yazılır)."""
    try:
        kayit = kev.bul(cve_id)
        kev.erisilemedi = False
        return kayit
    except Exception as e:
        log.warning("KEV kullanılamadı: %s", e)
        kev.erisilemedi = True
        return None


def cve_ozeti(cve: dict, kev: KEV) -> dict:
    """Listelerde kullanılan kısa özet."""
    cvss = cvss_cikar(cve)
    kev_kaydi = kev_bul(kev, cve["id"])
    aciklama = ingilizce_aciklama(cve)
    return {
        "cve": cve["id"],
        "yayin_tarihi": (cve.get("published") or "")[:10],
        "cvss_puani": cvss["puan"],
        "cvss_surumu": cvss["surum"],
        "ciddiyet": cvss["ciddiyet"],
        "aktif_istismar_ediliyor": kev_kaydi is not None,
        **oncelik(cvss["puan"], kev_kaydi),
        "aciklama_en": aciklama[:300] + ("…" if len(aciklama) > 300 else ""),
        "nvd": nvd_linki(cve["id"]),
    }


# =====================================================================
# TOOL'LAR
# =====================================================================

@mcp.tool()
@hata_yakala
def cve_detay(cve_id: str) -> dict:
    """Bir CVE kaydının açıklamasını, CVSS puanını, ciddiyetini ve CISA'nın
    'aktif olarak istismar ediliyor' (KEV) listesinde olup olmadığını getirir.
    cve_id örneği: CVE-2021-44228. Savunma amaçlıdır."""
    _, nvd, kev = servisler()
    cve = nvd.cve_getir(cve_id)
    if cve is None:
        return {"hata": f"{cve_id.upper()} NVD'de bulunamadı. Bu CVE hakkında bilgi uydurma."}

    cvss = cvss_cikar(cve)
    kev_kaydi = kev_bul(kev, cve["id"])
    cwe = sorted({
        d["value"] for z in cve.get("weaknesses") or [] for d in z.get("description", [])
        if d.get("value", "").startswith("CWE-")
    })
    sonuc = {
        "cve": cve["id"],
        "durum": cve.get("vulnStatus"),
        "yayin_tarihi": (cve.get("published") or "")[:10],
        "son_guncelleme": (cve.get("lastModified") or "")[:10],
        "aciklama_en": ingilizce_aciklama(cve),
        "cvss_puani": cvss["puan"],
        "cvss_surumu": cvss["surum"],
        "ciddiyet": cvss["ciddiyet"],
        "cvss_vektoru": cvss["vektor"],
        "zayiflik_turu": cwe,
        "aktif_istismar_ediliyor": kev_kaydi is not None,
        **oncelik(cvss["puan"], kev_kaydi),
        "referanslar": [r["url"] for r in (cve.get("references") or [])[:5]],
        "nvd": nvd_linki(cve["id"]),
        "kaynak": "NIST NVD + CISA KEV",
    }
    if getattr(kev, "erisilemedi", False):
        sonuc["aktif_istismar_ediliyor"] = None
        sonuc["uyari"] = "CISA KEV listesine şu an ulaşılamadı; aktif istismar bilgisi bilinmiyor."
    if cvss["puan"] is None:
        sonuc["not"] = "NVD bu kaydı henüz puanlamamış (yeni yayımlanmış olabilir)."
    if kev_kaydi:
        sonuc["kev"] = {
            "eklenme_tarihi": kev_kaydi.get("dateAdded"),
            "urun": f"{kev_kaydi.get('vendorProject')} {kev_kaydi.get('product')}",
            "fidye_yazilimi_kullanimi": kev_kaydi.get("knownRansomwareCampaignUse"),
            "gerekli_eylem": kev_kaydi.get("requiredAction"),
            "son_tarih": kev_kaydi.get("dueDate"),
        }
    return sonuc


@mcp.tool()
@hata_yakala
def cve_ara(kelime: str = "", ciddiyet: str = "", gun: int = 7, en_fazla: int = 20) -> dict:
    """Son `gun` gün içinde yayımlanan CVE'leri anahtar kelimeye ve ciddiyete göre arar.
    kelime: ürün veya konu (ör. 'django', 'openssl'); boş bırakılabilir.
    ciddiyet: Düşük, Orta, Yüksek veya Kritik (boş = hepsi). gun: 1–120.
    Sonuçlar öncelik sırasıyla döner ve her birinde aktif istismar bilgisi vardır."""
    _, nvd, kev = servisler()
    ciddiyet_kodu = ciddiyet_normalle(ciddiyet) if ciddiyet else None
    kayitlar, toplam = nvd.ara(kelime, ciddiyet_kodu, gun)
    ozetler = [cve_ozeti(c, kev) for c in kayitlar]
    ozetler.sort(key=lambda o: o["oncelik_puani"], reverse=True)
    en_fazla = max(1, min(int(en_fazla), 100))
    return {
        "arama": {"kelime": kelime, "ciddiyet": ciddiyet_kodu, "gun": gun},
        "toplam_bulunan": toplam,
        "aktif_istismar_edilen_sayisi": sum(o["aktif_istismar_ediliyor"] for o in ozetler),
        "gosterilen": min(en_fazla, len(ozetler)),
        "sonuclar": ozetler[:en_fazla],
        "kaynak": "NIST NVD + CISA KEV",
    }


@mcp.tool()
@hata_yakala
def bagimlilik_tara(dosya_yolu: str = "", icerik: str = "") -> dict:
    """Bir Python projesinin requirements.txt dosyasındaki paket sürümlerini NVD'deki
    bilinen açıklarla karşılaştırır. icerik: requirements.txt dosyasının metni
    (kullanıcı yapıştırdıysa ya da dosyayı eklediyse bunu kullan). dosya_yolu: yalnızca
    yerel (Claude Desktop) kullanımda dosyanın tam yolu.
    Yalnızca eşleştirme tablosundaki paketler ve '==' ile sabitlenmiş sürümler taranabilir;
    diğerleri raporda ayrıca listelenir."""
    _, nvd, kev = servisler()
    if icerik.strip():
        if len(icerik) > tarama.EN_BUYUK_DOSYA:
            return {"hata": "İçerik çok büyük (1 MB üstü)."}
        metin = icerik
    elif HTTP_MODU:
        # Uzak sunucuda dosya yolu, kullanıcının değil SUNUCUNUN diskini gösterir;
        # sunucudaki dosyaların okunmasını önlemek için yol kabul edilmez.
        return {"hata": "Uzak sunucu dosya yolu okuyamaz. requirements.txt içeriğini "
                        "'icerik' parametresiyle gönder (kullanıcıdan dosyayı yapıştırmasını iste)."}
    elif dosya_yolu:
        metin = tarama.dosyayi_oku(dosya_yolu)
    else:
        return {"hata": "dosya_yolu ya da icerik verilmeli."}
    paketler = tarama.requirements_oku(metin)
    eslesmeler = tarama.eslesmeleri_yukle()

    bulgular, temiz, kapsam_disi, sabitsiz = [], [], [], []
    for p in paketler:
        if p.get("okunamadi"):
            kapsam_disi.append({"paket": p["ad"], "neden": "satır okunamadı"})
            continue
        cpe = eslesmeler.get(p["ad"])
        if cpe is None:
            kapsam_disi.append({"paket": p["ad"], "neden": "NVD eşleştirme tablosunda yok"})
            continue
        kurulu = tarama.surum(p["surum"])
        if kurulu is None:
            sabitsiz.append({"paket": p["ad"], "kosul": p["kosul"],
                             "neden": "sürüm '==' ile sabitlenmemiş, hangi sürümün kurulu olduğu bilinmiyor"})
            continue

        aciklar = []
        for cve in nvd.urune_gore(cpe):
            etkili, duzeltilen = tarama.cve_paketi_etkiliyor(cve, cpe, kurulu)
            if etkili:
                ozet = cve_ozeti(cve, kev)
                ozet["duzeltilen_surum"] = duzeltilen
                ozet.pop("aciklama_en", None)
                aciklar.append(ozet)

        if not aciklar:
            temiz.append(f"{p['ad']}=={p['surum']}")
            continue
        aciklar.sort(key=lambda o: o["oncelik_puani"], reverse=True)
        duzeltmeler = [tarama.surum(a["duzeltilen_surum"]) for a in aciklar if a["duzeltilen_surum"]]
        bulgular.append({
            "paket": p["ad"],
            "kurulu_surum": p["surum"],
            "acik_sayisi": len(aciklar),
            "aktif_istismar_edilen": sum(a["aktif_istismar_ediliyor"] for a in aciklar),
            "en_yuksek_oncelik": aciklar[0]["oncelik"],
            "onerilen_en_dusuk_surum": str(max(duzeltmeler)) if duzeltmeler else None,
            "aciklar": aciklar[:PAKET_BASINA_EN_FAZLA],
            "gosterilmeyen_acik": max(0, len(aciklar) - PAKET_BASINA_EN_FAZLA),
        })

    bulgular.sort(key=lambda b: b["aciklar"][0]["oncelik_puani"], reverse=True)  # aciklar zaten sıralı
    return {
        "dosya": str(Path(dosya_yolu).expanduser()) if dosya_yolu and not icerik.strip() else "yapıştırılan içerik",
        "ozet": {
            "toplam_paket": len(paketler),
            "acik_bulunan_paket": len(bulgular),
            "toplam_acik": sum(b["acik_sayisi"] for b in bulgular),
            "temiz_paket": len(temiz),
            "taranamayan": len(kapsam_disi) + len(sabitsiz),
        },
        "bulgular": bulgular,
        "temiz": temiz,
        "kapsam_disi": kapsam_disi,
        "surumu_sabit_olmayan": sabitsiz,
        "uyari": ("Tarama yalnızca NVD eşleştirme tablosundaki paketleri kapsar. "
                  "Kapsam dışı paketler 'açıksız' anlamına gelmez."),
        "kaynak": "NIST NVD + CISA KEV",
    }


@mcp.tool()
@hata_yakala
def aktif_istismar_edilenler(urun: str = "", gun: int = 30) -> dict:
    """CISA'nın 'gerçek saldırılarda istismar edildiği bilinen açıklar' (KEV) listesine
    son `gun` gün içinde eklenen kayıtları getirir. urun: üretici veya ürün adı
    (ör. 'Microsoft', 'Chrome'); boş bırakılırsa hepsi."""
    _, _, kev = servisler()
    kayitlar = kev.son_eklenenler(urun, gun)
    return {
        "urun": urun or "hepsi",
        "gun": gun,
        "sayi": len(kayitlar),
        "katalog": kev.bilgi(),
        "kayitlar": [{
            "cve": k["cveID"],
            "urun": f"{k.get('vendorProject')} {k.get('product')}",
            "ad": k.get("vulnerabilityName"),
            "eklenme_tarihi": k.get("dateAdded"),
            "fidye_yazilimi_kullanimi": k.get("knownRansomwareCampaignUse"),
            "nvd": nvd_linki(k["cveID"]),
        } for k in kayitlar[:30]],
        "not": "En yeni 30 kayıt gösterilir. CISA'nın önerdiği eylem: üreticinin güncellemesini uygulamak.",
        "kaynak": "CISA KEV",
    }


@mcp.tool()
@hata_yakala
def oncelik_sirala(cve_listesi: list[str]) -> dict:
    """Verilen CVE numaralarını önce hangisinin yamanması gerektiğine göre sıralar.
    Ölçüt: CVSS puanı + CISA'ya göre aktif istismar (+5) + fidye yazılımı kullanımı (+3).
    En fazla 50 CVE."""
    _, nvd, kev = servisler()
    sirali, bulunamayan = [], []
    for cve_id in list(dict.fromkeys(cve_listesi))[:50]:
        cve = nvd.cve_getir(cve_id)
        if cve is None:
            bulunamayan.append(cve_id)
            continue
        ozet = cve_ozeti(cve, kev)
        ozet.pop("aciklama_en", None)
        sirali.append(ozet)
    sirali.sort(key=lambda o: o["oncelik_puani"], reverse=True)
    for i, o in enumerate(sirali, 1):
        o["sira"] = i
    return {"sirali": sirali, "bulunamayan": bulunamayan,
            "yontem": "CVSS + aktif istismar (+5) + fidye yazılımı (+3)"}


@mcp.tool()
@hata_yakala
def alarm_kur(urun: str, min_ciddiyet: str = "Yüksek") -> dict:
    """Bir ürün veya Python paketi için yeni açık alarmı kurar. Bu ürünü etkileyen,
    en az `min_ciddiyet` düzeyinde (Düşük, Orta, Yüksek, Kritik) yeni bir CVE çıkarsa
    ya da ürün CISA'nın aktif istismar listesine eklenirse Telegram'dan bildirim gelir.
    Bildirimleri arka planda çalışan watcher.py gönderir."""
    db, _, _ = servisler()
    urun = urun.strip()
    if not urun:
        raise ValueError("Ürün adı boş olamaz.")
    seviye = ciddiyet_normalle(min_ciddiyet)
    cpe = tarama.eslesmeleri_yukle().get(urun.lower().replace("_", "-"))
    alarm_id = db.alarm_ekle(urun, cpe, seviye)
    return {
        "alarm_id": alarm_id,
        "urun": urun,
        "min_ciddiyet": seviye,
        "eslesme_yontemi": f"CPE ({cpe})" if cpe else "CVE açıklamasında ürün adı geçmesi",
        "not": "Bildirimlerin gelmesi için watcher.py'nin çalışıyor olması gerekir.",
    }


@mcp.tool()
@hata_yakala
def alarmlari_listele() -> dict:
    """Kurulu tüm zafiyet alarmlarını listeler."""
    db, _, _ = servisler()
    alarmlar = db.alarmlar()
    return {"sayi": len(alarmlar), "alarmlar": alarmlar}


@mcp.tool()
@hata_yakala
def alarm_sil(alarm_id: int) -> dict:
    """Numarası verilen alarmı siler (numaraları alarmlari_listele gösterir)."""
    db, _, _ = servisler()
    if db.alarm_sil(int(alarm_id)):
        return {"silindi": alarm_id}
    return {"hata": f"{alarm_id} numaralı alarm yok."}


# =====================================================================
# RESOURCE'LAR
# =====================================================================

@mcp.resource("zafiyet://cvss-olcegi", mime_type="text/markdown")
def cvss_olcegi() -> str:
    """CVSS 0–10 puanlaması ve ciddiyet eşikleri."""
    return """# CVSS ölçeği (v3.x ve v4.0)

| Puan | Ciddiyet |
|------|----------|
| 0.0 | Yok (None) |
| 0.1 – 3.9 | Düşük (Low) |
| 4.0 – 6.9 | Orta (Medium) |
| 7.0 – 8.9 | Yüksek (High) |
| 9.0 – 10.0 | Kritik (Critical) |

CVSS 2.0'da yalnızca Düşük (0–3.9), Orta (4.0–6.9) ve Yüksek (7.0–10.0) vardır.

CVSS bir açığın *ne kadar kötü olabileceğini* ölçer, *gerçekten kullanılıp
kullanılmadığını* ölçmez. Bu yüzden bu sunucu önceliklendirmede CISA KEV
listesini de kullanır: aktif istismar +5, fidye yazılımı kullanımı +3 puan.
Kaynak: FIRST, CVSS v3.1 / v4.0 belirtimi (first.org/cvss).
"""


@mcp.resource("zafiyet://paket-eslesmeleri", mime_type="application/json")
def paket_eslesmeleri() -> str:
    """Python paket adlarının NVD ürün (CPE) karşılıkları; taramanın kapsamını gösterir."""
    return (tarama.ESLESME_DOSYASI).read_text(encoding="utf-8")


@mcp.resource("zafiyet://kev-durumu", mime_type="application/json")
def kev_durumu() -> str:
    """Yerel CISA KEV önbelleğinin sürümü ve kayıt sayısı."""
    _, _, kev = servisler()
    return json.dumps(kev.bilgi(), ensure_ascii=False, indent=2)


# =====================================================================
# PROMPT'LAR
# =====================================================================

@mcp.prompt()
def guvenlik_raporu(dosya_yolu: str) -> str:
    """Bir proje için yönetici özeti biçiminde güvenlik raporu şablonu."""
    return f"""{dosya_yolu} dosyasını bagimlilik_tara tool'u ile tara ve Türkçe bir güvenlik raporu yaz.

Biçim:
1. **Yönetici özeti** (3–4 cümle, teknik olmayan biri için): genel risk durumu ve en acil iş.
2. **Acil eylemler**: önceliği ACİL veya YÜKSEK olan paketler; her biri için hangi sürüme
   güncellenmesi gerektiği.
3. **Bulgular tablosu**: Paket | Kurulu sürüm | Açık sayısı | Aktif istismar | Önerilen sürüm.
4. **Taranamayanlar**: kapsam dışı ve sürümü sabitlenmemiş paketler; bunların açıksız
   olduğu anlamına gelmediğini belirt.
5. **Kaynaklar**: NIST NVD ve CISA KEV.

İstismar kodu veya saldırı adımı yazma; yalnızca etkiyi ve düzeltmeyi anlat."""


@mcp.prompt()
def cve_basitce_anlat(cve_id: str) -> str:
    """Bir açığı teknik olmayan birine anlatma şablonu."""
    return f"""{cve_id} açığını cve_detay tool'u ile getir ve teknik bilgisi olmayan birine
Türkçe olarak anlat:

- Hangi yazılımı etkiliyor ve bu yazılım nerelerde kullanılır?
- Saldırgan ne yapabilir? (günlük hayattan bir benzetmeyle, teknik ayrıntıya girmeden)
- Ne kadar ciddi? CVSS puanını ve gerçekten saldırılarda kullanılıp kullanılmadığını söyle.
- Kişi ya da kurum ne yapmalı? (güncelleme, yama, geçici önlem)

İstismar kodu veya saldırı adımları verme. Veri bulunamazsa bilgi uydurma."""


if HTTP_MODU:
    from starlette.requests import Request
    from starlette.responses import HTMLResponse, JSONResponse
    from zafiyet.oauth import bilgi_sayfasi

    @mcp.custom_route("/giris", methods=["GET", "POST"])
    async def giris(request: Request):
        return await saglayici.giris_sayfasi(request)

    @mcp.custom_route("/", methods=["GET"])
    async def ana_sayfa(request: Request):
        return HTMLResponse(bilgi_sayfasi(f"{saglayici.temel_url}/mcp"))

    @mcp.custom_route("/saglik", methods=["GET"])
    async def saglik(request: Request):
        return JSONResponse({"durum": "çalışıyor"})


def _izleyiciyi_baslat() -> None:
    """Uzak modda alarm izleyicisini sunucuyla aynı süreçte arka planda çalıştırır."""
    if os.getenv("IZLEYICI", "1") == "0":
        return
    import watcher
    threading.Thread(target=watcher.dongu, name="izleyici", daemon=True).start()
    log.info("Alarm izleyicisi arka planda başlatıldı")


if __name__ == "__main__":
    if HTTP_MODU:
        _izleyiciyi_baslat()
        mcp.run(transport="streamable-http")
    else:
        mcp.run()
