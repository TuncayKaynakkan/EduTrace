"""Group individual alerts into incidents.

A port scan or a flood raises dozens of alerts from the same address within
minutes. Reading them one by one hides the story, so the history view also
offers them grouped: alerts from one IP stay in the same incident until the
address has been quiet for ``ARALIK_SN`` seconds.

Grouping happens when the history is read. Nothing is stored twice and the
database schema does not change.
"""

from __future__ import annotations

from collections import Counter
from typing import Any, Iterable

ARALIK_SN = 300  # quiet time that closes an incident
CIZELGE_SINIRI = 50  # alerts kept in one incident's timeline


def _olay_olustur(ip: str, uyeler: list[dict[str, Any]]) -> dict[str, Any]:
    """Build the incident record from alerts sorted oldest to newest."""
    baslangic = uyeler[0]["zaman"]
    turler = Counter(u["saldiri_turu"] for u in uyeler)
    return {
        "id": f"{ip}@{int(baslangic)}",
        "ip": ip,
        "baslangic": baslangic,
        "bitis": uyeler[-1]["zaman"],
        "adet": len(uyeler),
        "turler": [{"tur": t, "adet": n} for t, n in turler.most_common()],
        "kaynaklar": sorted({u["kaynak"] for u in uyeler}),
        "engellendi": any(u["engellendi"] for u in uyeler),
        "son_islem": uyeler[-1]["islem"],
        # The newest alerts matter most when the timeline is cut
        "zaman_cizelgesi": uyeler[-CIZELGE_SINIRI:],
        "cizelge_kesildi": len(uyeler) > CIZELGE_SINIRI,
    }


def olaylari_grupla(
    uyarilar: Iterable[dict[str, Any]], aralik_sn: float = ARALIK_SN
) -> list[dict[str, Any]]:
    """Return incidents built from ``uyarilar``, newest first.

    ``uyarilar`` are the dicts ``OlayGecmisi.listele`` returns, in any order.
    """
    adrese_gore: dict[str, list[dict[str, Any]]] = {}
    for u in uyarilar:
        adrese_gore.setdefault(u["ip"], []).append(u)

    olaylar: list[dict[str, Any]] = []
    for ip, liste in adrese_gore.items():
        liste.sort(key=lambda u: u["zaman"])
        grup = [liste[0]]
        for u in liste[1:]:
            if u["zaman"] - grup[-1]["zaman"] > aralik_sn:
                olaylar.append(_olay_olustur(ip, grup))
                grup = []
            grup.append(u)
        olaylar.append(_olay_olustur(ip, grup))

    olaylar.sort(key=lambda o: (o["bitis"], o["baslangic"]), reverse=True)
    return olaylar
