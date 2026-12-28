"""Önceliklendirme: CVSS puanı + gerçekten istismar ediliyor mu + fidye yazılımı kullanımı."""
from __future__ import annotations

KEV_EK_PUANI = 5.0
FIDYE_EK_PUANI = 3.0


def oncelik(cvss_puani: float | None, kev_kaydi: dict | None) -> dict:
    """Bir açık için öncelik puanı (0–18), düzey ve gerekçe üretir.

    Fikir: CVSS "ne kadar kötü olabilir"i söyler, KEV "şu anda saldırıda
    kullanılıyor mu"yu söyler. Orta puanlı ama aktif istismar edilen bir açık,
    yüksek puanlı ama kimsenin kullanmadığı bir açıktan önce yamanmalıdır.
    """
    gerekce = []
    puan = float(cvss_puani or 0.0)
    if cvss_puani is None:
        gerekce.append("CVSS puanı henüz yok")
    else:
        gerekce.append(f"CVSS {cvss_puani}")

    fidye = False
    if kev_kaydi:
        puan += KEV_EK_PUANI
        gerekce.append("CISA: gerçek saldırılarda istismar ediliyor")
        if kev_kaydi.get("knownRansomwareCampaignUse") == "Known":
            fidye = True
            puan += FIDYE_EK_PUANI
            gerekce.append("fidye yazılımı kampanyalarında kullanılmış")
        if kev_kaydi.get("dueDate"):
            gerekce.append(f"CISA'nın ABD kurumlarına verdiği son yama tarihi: {kev_kaydi['dueDate']}")

    if kev_kaydi and (fidye or (cvss_puani or 0) >= 7.0):
        duzey = "ACİL"
    elif kev_kaydi or (cvss_puani or 0) >= 9.0:
        duzey = "YÜKSEK"
    elif (cvss_puani or 0) >= 7.0:
        duzey = "ORTA"
    else:
        duzey = "DÜŞÜK"

    return {"oncelik_puani": round(puan, 1), "oncelik": duzey, "gerekce": "; ".join(gerekce)}
