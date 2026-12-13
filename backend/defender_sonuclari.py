"""Read what Windows Defender has already detected, from the Windows event log.

EduTrace never starts a scan and never touches Defender's settings: it only reads the
"Microsoft Defender Antivirus / Operational" log (detection events 1116 and 1117) with
the built-in ``wevtutil`` tool and shows the result next to EduTrace's own network events.
No extra package is needed and nothing leaves the machine.

A missing log (another antivirus, Defender off, not Windows) or any tool error gives an
empty list, never an exception.
"""

from __future__ import annotations

import subprocess
import sys
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, replace
from typing import Any, Callable

KAYIT_ADI = "Microsoft-Windows-Windows Defender/Operational"
# 1116 = malware detected, 1117 = Defender took action
OLAY_KIMLIKLERI = (1116, 1117)
MAKS_OLAY = 50
MAKS_CIKTI_BAYT = 2 * 1024 * 1024
ZAMAN_ASIMI_SN = 20
MAKS_METIN = 400


@dataclass(frozen=True)
class DefenderTespiti:
    kayit_no: int
    zaman: str
    tehdit: str
    yol: str
    siddet: str
    surec: str
    islem_yapildi: bool  # event 1117: Defender already acted on it

    def sozluk(self) -> dict[str, Any]:
        return asdict(self)


def _yerel(etiket: str) -> str:
    return etiket.rsplit("}", 1)[-1]


def _yol_temizle(deger: str) -> str:
    """Defender writes paths as ``file:_C:\\x\\y.exe``; keep the plain path."""
    deger = deger.strip()
    if deger.lower().startswith("file:_"):
        deger = deger[6:]
    return deger[:MAKS_METIN]


def ayristir(xml_metin: str) -> list[DefenderTespiti]:
    """Parse ``wevtutil qe /f:xml`` output (a run of <Event> elements without a root)."""
    try:
        kok = ET.fromstring("<Olaylar>" + xml_metin + "</Olaylar>")
    except ET.ParseError:
        return []
    sonuc: list[DefenderTespiti] = []
    for olay in kok:
        sistem: dict[str, Any] = {}
        veri: dict[str, str] = {}
        for oge in olay.iter():
            ad = _yerel(oge.tag)
            if ad == "EventID" and (oge.text or "").strip().isdigit():
                sistem["kimlik"] = int(oge.text.strip())
            elif ad == "EventRecordID" and (oge.text or "").strip().isdigit():
                sistem["kayit"] = int(oge.text.strip())
            elif ad == "TimeCreated":
                sistem["zaman"] = oge.attrib.get("SystemTime", "")
            elif ad == "Data" and oge.attrib.get("Name"):
                veri[oge.attrib["Name"]] = (oge.text or "").strip()
        if sistem.get("kimlik") not in OLAY_KIMLIKLERI or "kayit" not in sistem:
            continue
        tehdit = veri.get("Threat Name", "")
        if not tehdit:
            continue
        sonuc.append(DefenderTespiti(
            kayit_no=sistem["kayit"],
            zaman=sistem.get("zaman", "")[:40],
            tehdit=tehdit[:MAKS_METIN],
            yol=_yol_temizle(veri.get("Path", "")),
            siddet=veri.get("Severity Name", "")[:40],
            surec=veri.get("Process Name", "")[:MAKS_METIN],
            islem_yapildi=sistem["kimlik"] == 1117,
        ))
    return sonuc


def tekille(tespitler: list[DefenderTespiti]) -> list[DefenderTespiti]:
    """Defender logs one detection as several events within the same second (a detection event
    plus an action event, or the same one repeated). Keep one row per second, threat and path,
    in the order given, and mark it acted-on if any of its events was an action."""
    sirali: dict[tuple[str, str, str], DefenderTespiti] = {}
    for t in tespitler:
        anahtar = (t.zaman[:19], t.tehdit, t.yol)
        onceki = sirali.get(anahtar)
        if onceki is None:
            sirali[anahtar] = t
        elif t.islem_yapildi and not onceki.islem_yapildi:
            sirali[anahtar] = replace(onceki, islem_yapildi=True)
    return list(sirali.values())


def _wevtutil(komut: list[str]) -> str:
    sonuc = subprocess.run(
        komut, capture_output=True, timeout=ZAMAN_ASIMI_SN, check=False, shell=False,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if sonuc.returncode != 0:
        return ""
    return sonuc.stdout[:MAKS_CIKTI_BAYT].decode("utf-8", errors="replace")


def son_tespitler(
    calistir: Callable[[list[str]], str] = _wevtutil, windows_mu: bool | None = None,
) -> list[DefenderTespiti]:
    """The newest Defender detections, newest first; empty when the log cannot be read."""
    if not (sys.platform == "win32" if windows_mu is None else windows_mu):
        return []
    sorgu = "*[System[(" + " or ".join(f"EventID={k}" for k in OLAY_KIMLIKLERI) + ")]]"
    komut = ["wevtutil", "qe", KAYIT_ADI, f"/q:{sorgu}", f"/c:{MAKS_OLAY}", "/rd:true", "/f:xml"]
    try:
        return tekille(ayristir(calistir(komut)))
    except (OSError, subprocess.SubprocessError):
        return []
