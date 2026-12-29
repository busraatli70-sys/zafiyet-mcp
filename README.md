# Siber Güvenlik Zafiyet Asistanı (MCP)

Claude Desktop'a **NIST NVD** ve **CISA KEV** verilerine erişim veren bir Model Context Protocol (MCP) sunucusu.
Doğal dille CVE sorgulanır, bir Python projesinin `requirements.txt` dosyası taranır, açıklar
gerçek saldırı bilgisine göre önceliklendirilir ve yeni açıklar için Telegram'dan bildirim gelir.

> Yalnızca savunma amaçlıdır. Sunucu, modele istismar kodu üretmemesini ve bunun yerine
> güncelleme/yama önermesini söyler.

## Ne yapar?

| Tür | Ad | Görev |
|---|---|---|
| Tool | `cve_detay(cve_id)` | Açıklama, CVSS (4.0/3.1/3.0/2.0), CWE, KEV durumu, öncelik |
| Tool | `cve_ara(kelime, ciddiyet, gun)` | Son N günün açıklarını arar, aktif istismar bilgisiyle sıralar |
| Tool | `bagimlilik_tara(dosya_yolu)` | requirements.txt sürümlerini NVD aralıklarıyla karşılaştırır, düzelten sürümü önerir |
| Tool | `aktif_istismar_edilenler(urun, gun)` | CISA KEV'e son eklenenler |
| Tool | `oncelik_sirala(cve_listesi)` | CVSS + aktif istismar (+5) + fidye yazılımı (+3) |
| Tool | `alarm_kur`, `alarmlari_listele`, `alarm_sil` | Alarm yönetimi |
| Resource | `zafiyet://cvss-olcegi`, `zafiyet://paket-eslesmeleri`, `zafiyet://kev-durumu` | Başvuru verileri |
| Prompt | `guvenlik_raporu`, `cve_basitce_anlat` | Hazır şablonlar |

**Önceliklendirme fikri:** CVSS bir açığın *ne kadar kötü olabileceğini* ölçer, *gerçekten
kullanılıp kullanılmadığını* ölçmez. Örneğin CVE-2023-4863 (CVSS 8.8, aktif istismar ediliyor)
bu sistemde CVE-2022-34265'in (CVSS 9.8, istismar bilinmiyor) önüne geçer.

## Kurulum (Windows)

Gereken: Python 3.10+ (python.org, kurarken "Add to PATH" işaretli), Claude Desktop.

| Adım | Dosya | Ne yapar |
|---|---|---|
| 1 | `kur.bat` | Sanal ortam, kütüphaneler, testler (27 test) |
| 2 | `yeniden_baslat.bat` | Claude'u kapatır, sunucuyu ayara ekler, Claude'u açar |
| 3 | `telegram_kur.bat` | Bot token'ını sorar, chat ID'yi bulur, `.env`'e yazar, deneme mesajı yollar |

Hepsi çift tıklamayla çalışır.

### Kurulumda öğrenilenler

- **MCP SDK sürümü:** `requirements.txt` SDK'yı `mcp<2` ile sabitler. SDK 2.x'te `FastMCP`'nin adı
  `MCPServer` oldu; düz `pip install mcp` bu kodu bozar.
- **Ayar dosyasının yeri:** Yeni Claude Desktop sürümleri ayarı
  `%LOCALAPPDATA%\Claude-Data\<profil>\claude_desktop_config.json` içinde tutar
  (eski yer `%APPDATA%\Claude`). Doğru dosyayı Ayarlar → Masaüstü uygulaması → Uzantılar →
  **Yapılandırmayı düzenle** açar. `claude_ayarla.py` bilinen tüm yerleri bulup önce yedek alır.
- **Claude açıkken düzenleme:** Claude bu dosyayı kapanırken yeniden yazar; açıkken yapılan
  değişiklik kaybolur. Bu yüzden `yeniden_baslat.bat` önce Claude'u kapatır.
- **CISA 403:** cisa.gov bot gibi görünen istekleri engelleyebilir. Sunucu tarayıcı kimliğiyle
  ister, olmazsa CISA'nın GitHub'daki resmi kopyasını (`cisagov/kev-data`) kullanır.
- **Token güvenliği:** httpx log'ları istek adresini yazar; Telegram adresinde token olduğu için
  bu log'lar kapatıldı (projeksiyonda token görünmesin).

## Kullanım

Claude Desktop'ta yeni bir sohbet açıp sorun:

1. *CVE-2021-44228 nedir, hâlâ istismar ediliyor mu?*
2. *C:\Users\ADIN\Documents\zafiyet-mcp\ornek\requirements.txt dosyasını tara*
3. *Son 7 günde yayımlanan kritik açıklardan hangileri gerçek saldırılarda kullanılıyor?*
4. *Django için yüksek ya da kritik bir açık çıkarsa bana haber ver*

### Bildirimler

| Dosya | Ne yapar |
|---|---|
| `izleyici.bat` | Pencere açıkken NVD'yi saatte bir, KEV'i 6 saatte bir kontrol eder |
| `demo_bildirim.bat` | Eski bir Django açığını (CVE-2022-34265) "yeni" sayıp bildirim gönderir |

Aynı CVE aynı alarm için ikinci kez gönderilmez. Telegram yoksa masaüstü bildirimi kullanılır.

## Uzak kullanım: link ile bağlanma ve şifreli giriş

Sunucu internette bir adreste de çalışır. Böylece herkes (ör. ders hocası)
kendi Claude'una **link ile** ekleyebilir; bağlanırken **şifre** sorulur.

```
Claude ──(1) /register──────────▶ sunucu   istemci kaydı (Dynamic Client Registration)
Claude ──(2) /authorize ─▶ /giris ─▶ kullanıcı erişim şifresini girer
Claude ◀─(3) tek kullanımlık kod ── sunucu
Claude ──(4) /token (PKCE) ─────▶ sunucu   erişim anahtarı (30 gün) + yenileme anahtarı
Claude ──(5) /mcp + "Authorization: Bearer ..." ─▶ 8 tool, 3 resource, 2 prompt
```

- Anahtarsız ya da sahte anahtarlı istek **401** ile reddedilir.
- Anahtarlar `OAUTH_GIZLI` ile HMAC-SHA256 imzalıdır; sunucu yeniden başlasa da geçerli kalır.
- Uzak modda `bagimlilik_tara` dosya yolu kabul etmez (sunucunun diski okunmasın diye);
  requirements.txt içeriği yapıştırılır.
- Kod: `zafiyet/oauth.py`, testler: `tests/test_oauth.py`

**Render.com'a kurulum (ücretsiz):** render.com'a GitHub ile giriş → New → Blueprint →
bu depoyu seç → `ERISIM_SIFRESI` değerini gir → Deploy. Adres
`https://zafiyet-mcp-xxxx.onrender.com` gibi olur.

**Claude'a ekleme:** Ayarlar → Bağlayıcılar (Connectors) → Özel bağlayıcı ekle →
`https://…onrender.com/mcp` → Bağlan → açılan sayfada şifreyi gir.

**Yerelde deneme:** `set ERISIM_SIFRESI=en-az-8-karakter` ve `python server.py --http`
(adres: `http://localhost:8000/mcp`).

## Proje yapısı

```
zafiyet-mcp/
├── server.py                 MCP sunucusu (Claude Desktop başlatır)
├── watcher.py                Arka plan izleyicisi
├── zafiyet/
│   ├── nvd.py                NVD istemcisi, hız sınırı, CVSS ayrıştırma
│   ├── kev.py                CISA KEV, 6 saatlik önbellek, yedek kaynak
│   ├── tarama.py             requirements.txt ve sürüm aralığı karşılaştırması
│   ├── oncelik.py            Önceliklendirme
│   ├── bildirim.py           Telegram (yedek: masaüstü)
│   ├── db.py                 SQLite: önbellek, alarmlar, gönderilenler
│   └── paket_eslesmeleri.json  22 paket için PyPI → NVD CPE tablosu
├── claude_ayarla.py          Claude ayarına sunucuyu ekler
├── telegram_kur.py           Telegram kurulum yardımcısı
├── ornek/requirements.txt    Demo için eski, açıklı sürümler
├── tests/test_zafiyet.py     27 test (internet gerekmez): pytest
└── *.bat                     Windows kısayolları
```

## Test sonuçları (19 Aralık 2026, gerçek veriyle)

| Test | Sonuç |
|---|---|
| CVE-2021-44228 | CVSS 10.0, KEV'de, fidye yazılımı: Known, öncelik ACİL |
| Örnek requirements.txt | 10 paketin 8'inde 135 açık; colorama kapsam dışı, numpy sürümsüz olarak raporlandı |
| Son 7 gün kritik | 36 kritik açık, 2'si aktif istismar ediliyor (ilk sıralarda) |
| CISA son 14 gün | 49 yeni kayıt, katalog sürümü 2026.12.18 |
| Bildirim | Masaüstü ve Telegram'a ulaştı; tekrar gönderim engellendi |
| Birim testleri | 27/27 geçti |

## Bilinen sınırlar

- NVD'nin CPE eşleştirmesi tüm Python paketlerini kapsamaz; tablo dışındaki paketler
  "kapsam dışı" raporlanır (bu, açıksız oldukları anlamına gelmez).
- Yalnızca `==` ile sabitlenmiş sürümler taranır.
- Önerilen sürüm, bulunan açıkların en yüksek "düzeltilen sürüm"üdür; ana sürüm atlaması
  gerektirebilir (ör. Django 3.2 → 5.2).
- Ürün CVE listeleri 24 saat önbelleklenir; ilk tarama yavaş, sonrakiler hızlıdır.

## Kaynaklar

- modelcontextprotocol.io · github.com/modelcontextprotocol/python-sdk
- nvd.nist.gov/developers · cisa.gov/known-exploited-vulnerabilities-catalog · github.com/cisagov/kev-data
- first.org/cvss · packaging.pypa.io · core.telegram.org/bots/api
