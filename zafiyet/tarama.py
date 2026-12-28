"""requirements.txt taraması: paket sürümlerini NVD'deki etkilenen sürüm aralıklarıyla karşılaştırır."""
from __future__ import annotations

import json
import operator
from pathlib import Path
from typing import Iterable

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

ESLESME_DOSYASI = Path(__file__).resolve().parent / "paket_eslesmeleri.json"
EN_BUYUK_DOSYA = 1_000_000  # bayt


def eslesmeleri_yukle(yol: Path = ESLESME_DOSYASI) -> dict[str, str]:
    veri = json.loads(yol.read_text(encoding="utf-8"))
    return {canonicalize_name(k): v for k, v in veri["paketler"].items()}


def surum(metin: str | None) -> Version | None:
    if not metin:
        return None
    try:
        return Version(metin)
    except InvalidVersion:
        return None


def requirements_oku(metin: str) -> list[dict]:
    paketler = []
    for satir_no, ham in enumerate(metin.splitlines(), 1):
        satir = ham.split(" #", 1)[0].strip()
        if not satir or satir.startswith("#") or satir.startswith("-"):
            continue  # yorum, boş satır, -r / -e / --index-url gibi seçenekler
        try:
            req = Requirement(satir)
        except InvalidRequirement:
            paketler.append({"ad": satir, "surum": None, "kosul": None, "satir": satir_no, "okunamadi": True})
            continue
        belirticiler = list(req.specifier)
        sabit = None
        if len(belirticiler) == 1 and belirticiler[0].operator in ("==", "===") and "*" not in belirticiler[0].version:
            sabit = belirticiler[0].version
        paketler.append({
            "ad": canonicalize_name(req.name),
            "surum": sabit,
            "kosul": str(req.specifier) or None,
            "satir": satir_no,
        })
    return paketler


def tum_cpe_eslesmeleri(cve: dict) -> Iterable[dict]:
    for yapilandirma in cve.get("configurations") or []:
        for dugum in yapilandirma.get("nodes") or []:
            yield from dugum.get("cpeMatch") or []


_SINIRLAR = (
    ("versionStartIncluding", operator.ge),
    ("versionStartExcluding", operator.gt),
    ("versionEndIncluding", operator.le),
    ("versionEndExcluding", operator.lt),
)


def eslesme_etkiliyor_mu(eslesme: dict, uretici: str, urun: str, kurulu: Version) -> bool:
    """Tek bir NVD cpeMatch kaydı, kurulu sürümü etkiliyor mu?

    criteria örneği: cpe:2.3:a:djangoproject:django:*:*:*:*:*:*:*:*
    Sürüm alanı '*' ise aralık alanlarına (versionStart/End...) bakılır,
    belirli bir sürümse (ör. 3.2.1) doğrudan karşılaştırılır.
    """
    if not eslesme.get("vulnerable", False):
        return False
    parca = eslesme.get("criteria", "").split(":")
    if len(parca) < 7 or parca[3] != uretici or parca[4] != urun:
        return False

    cpe_surumu, guncelleme = parca[5], parca[6]
    if cpe_surumu not in ("*", "-", ""):
        metin = cpe_surumu if guncelleme in ("*", "-", "") else cpe_surumu + guncelleme
        v = surum(metin)
        return v is not None and v == kurulu

    sinir_var = False
    for anahtar, karsilastir in _SINIRLAR:
        if anahtar in eslesme:
            sinir = surum(eslesme[anahtar])
            if sinir is None:
                return False
            sinir_var = True
            if not karsilastir(kurulu, sinir):
                return False
    # Sınır yoksa ve sürüm '*' ise NVD "tüm sürümler" diyor demektir.
    return sinir_var or cpe_surumu == "*"


def cve_paketi_etkiliyor(cve: dict, cpe_on_eki: str, kurulu: Version) -> tuple[bool, str | None]:
    """(etkileniyor_mu, düzeltilen_ilk_sürüm) döner."""
    parca = cpe_on_eki.split(":")
    uretici, urun = parca[3], parca[4]
    etkili = False
    duzeltilen: Version | None = None
    for eslesme in tum_cpe_eslesmeleri(cve):
        if eslesme_etkiliyor_mu(eslesme, uretici, urun, kurulu):
            etkili = True
            aday = surum(eslesme.get("versionEndExcluding"))
            if aday and (duzeltilen is None or aday > duzeltilen):
                duzeltilen = aday
    return etkili, (str(duzeltilen) if duzeltilen else None)


def dosyayi_oku(dosya_yolu: str) -> str:
    yol = Path(dosya_yolu).expanduser()
    if not yol.is_file():
        raise FileNotFoundError(f"Dosya bulunamadı: {yol}")
    if yol.suffix.lower() != ".txt":
        raise ValueError("Yalnızca .txt uzantılı requirements dosyaları taranabilir.")
    if yol.stat().st_size > EN_BUYUK_DOSYA:
        raise ValueError("Dosya çok büyük (1 MB üstü).")
    return yol.read_text(encoding="utf-8", errors="replace")
