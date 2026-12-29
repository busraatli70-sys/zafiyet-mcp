"""Uzak (internet üzerinden) kullanım için OAuth 2.1 kimlik doğrulaması.

Claude bir "özel bağlayıcı" (custom connector) olarak sunucuya bağlanırken
standart MCP yetkilendirme akışını izler:

1. /register  : Claude kendini istemci olarak kaydeder (Dynamic Client Registration)
2. /authorize : kullanıcı bu sunucunun /giris sayfasına yönlendirilir ve
                ERISIM_SIFRESI ile giriş yapar
3. /token     : Claude, giriş sonrası aldığı tek kullanımlık kodu erişim
                anahtarına (access token) çevirir (PKCE ile korunur)
4. /mcp       : her istekte "Authorization: Bearer <anahtar>" gönderilir;
                anahtar yoksa ya da geçersizse sunucu 401 döner

Durumsuz (stateless) tasarım: istemci kimlikleri, kodlar ve anahtarlar
OAUTH_GIZLI ile HMAC-SHA256 imzalanmış küçük JSON paketleridir. Sunucu
yeniden başlasa bile (ücretsiz barındırmada sık olur) kayıtlar geçerli kalır;
veritabanına gerek yoktur. İmza sahte paket üretilmesini engeller.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import asyncio
import html
import json
import logging
import secrets
import time

from pydantic import AnyUrl
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

from mcp.server.auth.provider import (
    AccessToken, AuthorizationCode, AuthorizationParams, AuthorizeError,
    RefreshToken, TokenError, construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

log = logging.getLogger("zafiyet.oauth")

ERISIM_SURESI = 30 * 24 * 3600      # access token: 30 gün
YENILEME_SURESI = 180 * 24 * 3600   # refresh token: 180 gün
KOD_SURESI = 5 * 60                 # yetkilendirme kodu: 5 dakika
GIRIS_SURESI = 15 * 60              # giriş sayfasını doldurmak için süre


def _b64(veri: bytes) -> str:
    return base64.urlsafe_b64encode(veri).rstrip(b"=").decode()


def _b64_coz(metin: str) -> bytes:
    return base64.urlsafe_b64decode(metin + "=" * (-len(metin) % 4))


class ImzaliPaket:
    """JSON verisini imzalar / doğrular. Biçim: <veri>.<imza> (base64url)."""

    def __init__(self, gizli: str):
        self._anahtar = hashlib.sha256(gizli.encode()).digest()

    def _imza(self, veri: str, tur: str) -> str:
        return _b64(hmac.new(self._anahtar, f"{tur}|{veri}".encode(), hashlib.sha256).digest())

    def imzala(self, tur: str, icerik: dict) -> str:
        veri = _b64(json.dumps(icerik, separators=(",", ":")).encode())
        return f"{veri}.{self._imza(veri, tur)}"

    def coz(self, tur: str, paket: str) -> dict | None:
        """İmza doğruysa ve süresi dolmamışsa içeriği döner, değilse None."""
        try:
            veri, imza = paket.rsplit(".", 1)
            if not hmac.compare_digest(imza, self._imza(veri, tur)):
                return None
            icerik = json.loads(_b64_coz(veri))
        except (ValueError, json.JSONDecodeError):
            return None
        if "exp" in icerik and icerik["exp"] < time.time():
            return None
        return icerik

    def turet(self, metin: str) -> str:
        """İstemci sırrı gibi saklanması gerekmeyen, yeniden üretilebilir değerler."""
        return hmac.new(self._anahtar, f"sir|{metin}".encode(), hashlib.sha256).hexdigest()


def _kisa(client_id: str) -> str:
    return hashlib.sha256(client_id.encode()).hexdigest()[:16]


class SifreliOAuth:
    """MCP SDK'nın OAuthAuthorizationServerProvider arayüzünün uygulaması."""

    def __init__(self, temel_url: str, sifre: str, gizli: str):
        self.temel_url = temel_url.rstrip("/")
        self._sifre = sifre
        self._p = ImzaliPaket(gizli)
        self._kullanilan_kodlar: dict[str, float] = {}

    # --- istemci kaydı (Claude kendini kaydeder) ---
    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        bilgi = {
            "r": [str(u) for u in (client_info.redirect_uris or [])],
            "m": client_info.token_endpoint_auth_method,
            "n": client_info.client_name,
            "s": client_info.scope,
        }
        # Kimliğin kendisi imzalı paket: sunucu yeniden başlasa da tanınır.
        client_info.client_id = "z" + self._p.imzala("istemci", bilgi)
        if client_info.token_endpoint_auth_method != "none":
            client_info.client_secret = self._p.turet(client_info.client_id)
        log.info("Yeni istemci kaydedildi: %s", client_info.client_name or "adsız")

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        if not client_id.startswith("z"):
            return None
        bilgi = self._p.coz("istemci", client_id[1:])
        if bilgi is None:
            return None
        return OAuthClientInformationFull(
            client_id=client_id,
            client_secret=self._p.turet(client_id) if bilgi["m"] != "none" else None,
            redirect_uris=[AnyUrl(u) for u in bilgi["r"]],
            token_endpoint_auth_method=bilgi["m"],
            grant_types=["authorization_code", "refresh_token"],
            response_types=["code"],
            client_name=bilgi.get("n"),
            scope=bilgi.get("s"),
        )

    # --- yetkilendirme: kullanıcıyı giriş sayfasına gönder ---
    async def authorize(self, client: OAuthClientInformationFull,
                        params: AuthorizationParams) -> str:
        istek = self._p.imzala("giris", {
            "c": client.client_id,
            "st": params.state,
            "sc": params.scopes or [],
            "ch": params.code_challenge,
            "ru": str(params.redirect_uri),
            "rpe": params.redirect_uri_provided_explicitly,
            "res": params.resource,
            "exp": int(time.time()) + GIRIS_SURESI,
        })
        return f"{self.temel_url}/giris?istek={istek}"

    def sifre_dogru_mu(self, girilen: str) -> bool:
        return hmac.compare_digest(girilen.encode(), self._sifre.encode())

    def kod_uret(self, istek: dict) -> str:
        kod = self._p.imzala("kod", {
            "n": secrets.token_hex(8),
            "c": _kisa(istek["c"]),
            "sc": istek["sc"], "ch": istek["ch"], "ru": istek["ru"],
            "rpe": istek["rpe"], "res": istek["res"],
            "exp": int(time.time()) + KOD_SURESI,
        })
        return construct_redirect_uri(istek["ru"], code=kod, state=istek["st"])

    async def load_authorization_code(self, client: OAuthClientInformationFull,
                                      authorization_code: str) -> AuthorizationCode | None:
        k = self._p.coz("kod", authorization_code)
        if k is None or k["c"] != _kisa(client.client_id) or authorization_code in self._kullanilan_kodlar:
            return None
        return AuthorizationCode(
            code=authorization_code, scopes=k["sc"], expires_at=k["exp"],
            client_id=client.client_id, code_challenge=k["ch"],
            redirect_uri=AnyUrl(k["ru"]), redirect_uri_provided_explicitly=k["rpe"],
            resource=k["res"],
        )

    def _anahtarlar(self, client_id: str, scopes: list[str], resource: str | None) -> OAuthToken:
        simdi = int(time.time())
        ortak = {"c": _kisa(client_id), "sc": scopes, "res": resource}
        erisim = self._p.imzala("erisim", {**ortak, "exp": simdi + ERISIM_SURESI})
        yenileme = self._p.imzala("yenileme", {**ortak, "exp": simdi + YENILEME_SURESI})
        return OAuthToken(access_token=erisim, token_type="Bearer", expires_in=ERISIM_SURESI,
                          refresh_token=yenileme, scope=" ".join(scopes) or None)

    async def exchange_authorization_code(self, client: OAuthClientInformationFull,
                                          authorization_code: AuthorizationCode) -> OAuthToken:
        # Kod tek kullanımlık: kullanılanları süreleri dolana kadar hatırla.
        simdi = time.time()
        self._kullanilan_kodlar = {k: t for k, t in self._kullanilan_kodlar.items() if t > simdi}
        self._kullanilan_kodlar[authorization_code.code] = authorization_code.expires_at
        log.info("Giriş başarılı, erişim anahtarı verildi")
        return self._anahtarlar(client.client_id, authorization_code.scopes, authorization_code.resource)

    async def load_refresh_token(self, client: OAuthClientInformationFull,
                                 refresh_token: str) -> RefreshToken | None:
        r = self._p.coz("yenileme", refresh_token)
        if r is None or r["c"] != _kisa(client.client_id):
            return None
        return RefreshToken(token=refresh_token, client_id=client.client_id,
                            scopes=r["sc"], expires_at=r["exp"], resource=r["res"])

    async def exchange_refresh_token(self, client: OAuthClientInformationFull,
                                     refresh_token: RefreshToken, scopes: list[str]) -> OAuthToken:
        if scopes and not set(scopes) <= set(refresh_token.scopes):
            raise TokenError("invalid_scope", "İstenen yetki ilk girişte verilenden geniş")
        return self._anahtarlar(client.client_id, scopes or refresh_token.scopes, refresh_token.resource)

    async def load_access_token(self, token: str) -> AccessToken | None:
        a = self._p.coz("erisim", token)
        if a is None:
            return None
        return AccessToken(token=token, client_id=a["c"], scopes=a["sc"],
                           expires_at=a["exp"], resource=a["res"])

    async def revoke_token(self, token) -> None:  # durumsuz tasarımda iptal listesi tutulmaz
        return None

    # --- giriş sayfası ---
    async def giris_sayfasi(self, request: Request) -> Response:
        if request.method == "GET":
            istek = request.query_params.get("istek", "")
            if self._p.coz("giris", istek) is None:
                return HTMLResponse(_sayfa("Bağlantı geçersiz", "<p>Giriş bağlantısının süresi "
                                    "dolmuş. Claude'da bağlayıcıya yeniden bağlanın.</p>"), 400)
            return HTMLResponse(_giris_formu(istek))

        form = await request.form()
        istek_metni = str(form.get("istek", ""))
        istek = self._p.coz("giris", istek_metni)
        if istek is None:
            return HTMLResponse(_sayfa("Bağlantı geçersiz", "<p>Süre doldu, yeniden bağlanın.</p>"), 400)
        if not self.sifre_dogru_mu(str(form.get("sifre", ""))):
            log.warning("Hatalı giriş denemesi")
            await asyncio.sleep(1)  # deneme-yanılmayı yavaşlatır
            return HTMLResponse(_giris_formu(istek_metni, hata=True), 401)
        return RedirectResponse(self.kod_uret(istek), status_code=302)


def _sayfa(baslik: str, govde: str) -> str:
    return f"""<!DOCTYPE html><html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(baslik)} · Zafiyet Asistanı</title>
<style>
body{{font-family:system-ui,sans-serif;background:#0F1724;color:#E6EDF5;display:flex;
min-height:100vh;align-items:center;justify-content:center;margin:0;padding:16px}}
main{{background:#172234;border-radius:14px;padding:32px;max-width:440px;width:100%;
box-shadow:0 10px 40px #0006}}
h1{{font-size:22px;margin:0 0 6px}} p{{color:#B9C6D8;line-height:1.5}}
input{{width:100%;box-sizing:border-box;padding:12px;border-radius:8px;border:1px solid #33435C;
background:#0F1724;color:#fff;font-size:16px;margin:8px 0 16px}}
button{{width:100%;padding:12px;border:0;border-radius:8px;background:#E8613C;color:#fff;
font-size:16px;font-weight:600;cursor:pointer}}
.hata{{background:#4A1C1C;color:#FFB4A6;padding:10px;border-radius:8px}}
code{{background:#0F1724;padding:2px 6px;border-radius:4px;word-break:break-all}}
</style></head><body><main>{govde}</main></body></html>"""


def _giris_formu(istek: str, hata: bool = False) -> str:
    uyari = '<p class="hata">Şifre yanlış, tekrar deneyin.</p>' if hata else ""
    return _sayfa("Giriş", f"""<h1>🛡️ Siber Güvenlik Zafiyet Asistanı</h1>
<p>Claude bu MCP sunucusuna bağlanmak istiyor. Devam etmek için erişim şifresini girin.</p>
{uyari}<form method="post" action="/giris">
<input type="hidden" name="istek" value="{html.escape(istek)}">
<label for="sifre">Erişim şifresi</label>
<input id="sifre" name="sifre" type="password" autocomplete="current-password" required autofocus>
<button type="submit">Giriş yap ve Claude'a izin ver</button></form>""")


def bilgi_sayfasi(mcp_url: str) -> str:
    return _sayfa("MCP sunucusu", f"""<h1>🛡️ Siber Güvenlik Zafiyet Asistanı</h1>
<p>Bu adres bir <b>MCP sunucusudur</b>; Claude'u NIST NVD ve CISA KEV verilerine bağlar.
Tarayıcıda değil, Claude'da kullanılır.</p>
<p><b>Claude'a eklemek için:</b> Ayarlar → Bağlayıcılar (Connectors) → Özel bağlayıcı ekle
(Add custom connector) → şu adresi yapıştırın:</p>
<p><code>{html.escape(mcp_url)}</code></p>
<p>Bağlan'a basınca açılan sayfada erişim şifresini girin.</p>""")
