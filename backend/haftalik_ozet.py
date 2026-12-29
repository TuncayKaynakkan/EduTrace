"""One-page summary of the last week's alerts (free edition).

Built from the alert history when it is asked for; nothing is stored. Only
counts and the top few attackers leave this module, never alert text. The
simulation entry the user can trigger from the panel is left out, or a test
click would count as an attack.

The engine has no GeoIP database and sends nothing over the network, so the
summary names the most frequent source address, not a country.
"""

from __future__ import annotations

import time
from collections import Counter
from datetime import date, datetime, timedelta
from typing import Any, Iterable

SIMULASYON = "Simulasyon"
BILGI = "Bilgi"  # a heads-up about a new vulnerability, not an attack
EN_COK_SAYISI = 3


def _gercek(uyarilar: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    return [u for u in uyarilar if u.get("kaynak") not in (SIMULASYON, BILGI)]


def _tarih(saniye: float) -> date:
    return datetime.fromtimestamp(saniye).date()


def ozet_olustur(
    uyarilar: Iterable[dict[str, Any]], simdi: float | None = None, gun: int = 7
) -> dict[str, Any]:
    """Summary of the last ``gun`` calendar days (today included).

    Compared with the ``gun`` days before them. ``uyarilar`` are the dicts
    ``OlayGecmisi.listele`` returns and should cover ``2 * gun`` days for the
    comparison to be complete.
    """
    simdi = time.time() if simdi is None else simdi
    bugun = _tarih(simdi)
    gunler = [bugun - timedelta(days=i) for i in range(gun - 1, -1, -1)]  # oldest first
    onceki_gunler = {bugun - timedelta(days=i) for i in range(gun, 2 * gun)}
    uyarilar = _gercek(uyarilar)
    bu = [u for u in uyarilar if gunler[0] <= _tarih(u["zaman"]) <= bugun]
    onceki = [u for u in uyarilar if _tarih(u["zaman"]) in onceki_gunler]

    gunluk = [
        {"tarih": g.isoformat(), "adet": sum(1 for u in bu if _tarih(u["zaman"]) == g)}
        for g in gunler
    ]

    turler = Counter(u["saldiri_turu"] for u in bu)
    adresler = Counter(u["ip"] for u in bu)
    engellenen = [u for u in bu if u["engellendi"]]
    engellenen_adresler = {u["ip"] for u in engellenen}
    return {
        "gun": gun,
        "bitis": simdi,
        "toplam": len(bu),
        "engellenen": len(engellenen),
        "adres_sayisi": len(adresler),
        "engellenen_adres_sayisi": len(engellenen_adresler),
        "onceki_toplam": len(onceki),
        "turler": [{"tur": t, "adet": n} for t, n in turler.most_common(EN_COK_SAYISI)],
        "adresler": [
            {"ip": ip, "adet": n, "engellendi": ip in engellenen_adresler}
            for ip, n in adresler.most_common(EN_COK_SAYISI)
        ],
        "gunluk": gunluk,
    }


def _degisim(ozet: dict[str, Any], dil: str) -> str:
    simdi, onceki = ozet["toplam"], ozet["onceki_toplam"]
    if not onceki:
        return ""
    fark = round((simdi - onceki) * 100 / onceki)
    if fark == 0:
        return " (gecen haftayla ayni)" if dil != "en" else " (same as last week)"
    yon_tr, yon_en = ("fazla", "more") if fark > 0 else ("az", "fewer")
    if dil == "en":
        return f" ({abs(fark)}% {yon_en} than last week)"
    return f" (gecen haftadan %{abs(fark)} {yon_tr})"


def ozet_metni(ozet: dict[str, Any], dil: str = "tr") -> str:
    """The one-line version, for a notification or a share."""
    if ozet["toplam"] == 0:
        return "No alerts this week." if dil == "en" else "Bu hafta hic alarm olmadi."
    en_cok = ozet["adresler"][0]["ip"]
    tur = ozet["turler"][0]["tur"]
    if dil == "en":
        return (
            f"This week: {ozet['toplam']} alerts, {ozet['engellenen']} blocked. "
            f"Most active source: {en_cok}. Most common: {tur}.{_degisim(ozet, dil)}"
        )
    return (
        f"Bu hafta {ozet['toplam']} alarm, {ozet['engellenen']} tanesi engellendi. "
        f"En cok gelen adres: {en_cok}. En sik gorulen: {tur}.{_degisim(ozet, dil)}"
    )
