"""Uzak mod kimlik doğrulaması (zafiyet/oauth.py) testleri."""
import asyncio
import time

from pydantic import AnyUrl

from mcp.server.auth.provider import AuthorizationParams
from mcp.shared.auth import OAuthClientInformationFull
from zafiyet.oauth import ImzaliPaket, SifreliOAuth


def test_imza_bozulursa_reddedilir():
    p = ImzaliPaket("gizli")
    paket = p.imzala("erisim", {"a": 1})
    assert p.coz("erisim", paket) == {"a": 1}
    veri, imza = paket.split(".")
    assert p.coz("erisim", veri + "." + imza[:-2] + "AA") is None   # imza değişti
    assert p.coz("yenileme", paket) is None                        # başka tür
    assert ImzaliPaket("baska-gizli").coz("erisim", paket) is None  # başka anahtar


def test_suresi_dolan_paket_reddedilir():
    p = ImzaliPaket("gizli")
    assert p.coz("kod", p.imzala("kod", {"exp": time.time() - 1})) is None


def _akis(sifre_dogru=True):
    o = SifreliOAuth("https://ornek.test", "dogru-sifre", "gizli")
    istemci = OAuthClientInformationFull(
        client_id="gecici", redirect_uris=[AnyUrl("https://claude.ai/api/mcp/auth_callback")],
        token_endpoint_auth_method="client_secret_post",
        grant_types=["authorization_code", "refresh_token"])
    asyncio.run(o.register_client(istemci))
    kayitli = asyncio.run(o.get_client(istemci.client_id))
    assert kayitli and kayitli.client_secret == istemci.client_secret
    url = asyncio.run(o.authorize(kayitli, AuthorizationParams(
        state="s", scopes=[], code_challenge="c" * 43,
        redirect_uri=AnyUrl("https://claude.ai/api/mcp/auth_callback"),
        redirect_uri_provided_explicitly=True)))
    assert url.startswith("https://ornek.test/giris?istek=")
    return o, kayitli, url


def test_tam_giris_akisi_ve_tek_kullanimlik_kod():
    o, istemci, url = _akis()
    assert not o.sifre_dogru_mu("yanlis")
    istek = o._p.coz("giris", url.split("istek=")[1])
    yonlendirme = o.kod_uret(istek)
    kod = yonlendirme.split("code=")[1].split("&")[0]
    yuklu = asyncio.run(o.load_authorization_code(istemci, kod))
    assert yuklu is not None
    token = asyncio.run(o.exchange_authorization_code(istemci, yuklu))
    assert asyncio.run(o.load_access_token(token.access_token)) is not None
    assert asyncio.run(o.load_authorization_code(istemci, kod)) is None  # ikinci kullanım
    assert asyncio.run(o.load_access_token("sahte.anahtar")) is None


def test_sunucu_yeniden_baslayinca_anahtar_gecerli():
    o, istemci, url = _akis()
    istek = o._p.coz("giris", url.split("istek=")[1])
    kod = o.kod_uret(istek).split("code=")[1].split("&")[0]
    token = asyncio.run(o.exchange_authorization_code(
        istemci, asyncio.run(o.load_authorization_code(istemci, kod))))
    yeni = SifreliOAuth("https://ornek.test", "dogru-sifre", "gizli")   # "yeniden başlatma"
    assert asyncio.run(yeni.load_access_token(token.access_token)) is not None
    assert asyncio.run(yeni.get_client(istemci.client_id)) is not None
