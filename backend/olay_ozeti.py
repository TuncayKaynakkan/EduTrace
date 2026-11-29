"""Prompt and offline fallback for the one-paragraph summary of an incident.

The summary is requested from the history view, one incident at a time. Only
what the incident already shows leaves the machine (attack types, counts, the
address and the time span), and only when the user added a Gemini key.
"""

from __future__ import annotations

import time
from typing import Any

# Alerts of one incident listed in the prompt; the counts above cover the rest
ISTEM_ALARM_SINIRI = 15


def _sure_metni(olay: dict[str, Any], dil: str) -> str:
    saniye = max(0, int(olay["bitis"] - olay["baslangic"]))
    dakika, sn = divmod(saniye, 60)
    if dil == "en":
        return f"{dakika} min {sn} s" if dakika else f"{sn} s"
    return f"{dakika} dk {sn} sn" if dakika else f"{sn} sn"


def _zaman(saniye: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(saniye))


def _turler(olay: dict[str, Any]) -> str:
    return ", ".join(f"{t['tur']} x{t['adet']}" for t in olay["turler"])


def olay_ozeti_istemi(olay: dict[str, Any], dil: str = "tr") -> str:
    """Prompt asking for a short plain-language account of one incident."""
    cizelge = olay["zaman_cizelgesi"][-ISTEM_ALARM_SINIRI:]
    satirlar = "\n".join(
        f"- {_zaman(a['zaman'])} | {a['saldiri_turu']} | {a['islem']}" for a in cizelge
    )
    durum_en = "blocked" if olay["engellendi"] else "monitored only"
    durum_tr = "engellendi" if olay["engellendi"] else "yalnizca izlendi"
    if dil == "en":
        return f"""
You are EduTrace, an educational XDR assistant for university students and cybersecurity analysts.
Several alerts from one address were grouped into a single incident. Summarise it.

Source IP: {olay['ip']}
Alerts: {olay['adet']} over {_sure_metni(olay, dil)} ({_zaman(olay['baslangic'])} to {_zaman(olay['bitis'])})
Attack types: {_turler(olay)}
Status: {durum_en}
Newest alerts:
{satirlar}

Answer in at most 120 words, as plain text without markdown:
1. What happened, as one story (not alert by alert).
2. How serious it is.
3. One thing the user should do next.
"""
    return f"""
Sen EduTrace adinda, universite ogrencileri ve siber guvenlik analistleri icin tasarlanmis egitici bir XDR asistanisin.
Ayni adresten gelen birkac alarm tek bir olayda toplandi. Olayi ozetle.

Kaynak IP: {olay['ip']}
Alarm sayisi: {olay['adet']}, sure {_sure_metni(olay, dil)} ({_zaman(olay['baslangic'])} - {_zaman(olay['bitis'])})
Saldiri turleri: {_turler(olay)}
Durum: {durum_tr}
En yeni alarmlar:
{satirlar}

En fazla 120 kelimeyle, markdown kullanmadan duz metin olarak yanitla:
1. Ne oldu? Alarmlari tek tek sayma, tek bir hikaye olarak anlat.
2. Ne kadar ciddi?
3. Kullanici simdi ne yapmali? (tek madde)
"""


def varsayilan_olay_ozeti(olay: dict[str, Any], dil: str = "tr") -> str:
    """Summary built on this machine when Gemini is off or unreachable."""
    sure = _sure_metni(olay, dil)
    en_sik = olay["turler"][0]["tur"] if olay["turler"] else "?"
    if dil == "en":
        durum = "was blocked" if olay["engellendi"] else "was only monitored"
        return (
            f"{olay['ip']} raised {olay['adet']} alert(s) in {sure}, mostly '{en_sik}' "
            f"({len(olay['turler'])} attack type(s) in total). The activity {durum}. "
            "Add a Gemini key in the AI settings to get a written analysis."
        )
    durum = "engellendi" if olay["engellendi"] else "yalnizca izlendi"
    return (
        f"{olay['ip']} adresi {sure} icinde {olay['adet']} alarm uretti; en sik gorulen '{en_sik}' "
        f"(toplam {len(olay['turler'])} saldiri turu). Hareket {durum}. "
        "Yazili analiz icin yapay zeka ayarlarindan bir Gemini anahtari ekleyin."
    )
