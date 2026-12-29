"""Read-only reader for data/yeni_tehditler.json (newly published vulnerabilities).

The file is filled by the threat intelligence scan and downloaded from this repository.
A record whose network footprint matches turns into an informational alert.

Safety rules:
- A match never produces more than an ORTA alert: free-text records cannot prove
  that this machine is affected, so it is a heads-up, not an attack.
- It never blocks an IP or touches the firewall; it returns alerts and nothing else.
- A missing, empty or broken file (or record) yields no alerts instead of an error.
- Only records marked "dogrulandi" are used; unverified ones are ignored.
"""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass
from typing import Any, Callable, Iterable

import requests

from threat_rules import ThreatAlert

DOSYA = "yeni_tehditler.json"
ADRES = "https://raw.githubusercontent.com/TuncayKaynakkan/EduTrace/main/data/yeni_tehditler.json"
YENILEME_SN = 12 * 3600
INDIRME_ZAMAN_ASIMI = 15
BILDIRIM_ARALIGI_SN = 24 * 3600  # one notice per port and day; most records share 80/443
ORNEK_SAYISI = 3
MAKS_BAYT = 512 * 1024
MAKS_KAYIT = 200
MAKS_METIN = 1200
MAKS_SIDDET = "ORTA"
_SIDDET_SIRASI = ("DUSUK", "ORTA", "YUKSEK", "KRITIK")
_KIMLIK = re.compile(r"^[A-Za-z0-9._-]{1,40}$")
# "TCP 23", "UDP/161", "port 445"
_PORT_ESLESMESI = re.compile(r"(?:\btcp|\budp|\bport)\s*[/:]?\s*(\d{1,5})\b", re.IGNORECASE)
# Services named without a port number
_SERVIS_PORTLARI = {"telnet": 23, "https": 443, "http": 80, "rdp": 3389, "smb": 445, "ssh": 22}
_SERVIS = re.compile(r"\b(" + "|".join(_SERVIS_PORTLARI) + r")\b", re.IGNORECASE)


@dataclass(frozen=True)
class YeniTehdit:
    """One validated record of the file."""

    kimlik: str
    urun: str
    ozet: str
    onlem: str
    siddet: str
    portlar: frozenset[int]


def _metin(deger: Any) -> str:
    return deger.strip()[:MAKS_METIN] if isinstance(deger, str) else ""


def izden_portlar(iz: str) -> frozenset[int]:
    """Ports named in the footprint text: explicit ones ("TCP 23") and well-known service names."""
    portlar = {int(p) for p in _PORT_ESLESMESI.findall(iz) if 0 < int(p) < 65536}
    portlar |= {_SERVIS_PORTLARI[s.lower()] for s in _SERVIS.findall(iz)}
    return frozenset(portlar)


def kayit_ayristir(ham: Any) -> YeniTehdit | None:
    """Validate one raw record; None when it is malformed, unverified or has no port footprint."""
    if not isinstance(ham, dict) or ham.get("dogrulama") != "dogrulandi":
        return None
    kimlik = ham.get("id")
    if not isinstance(kimlik, str) or not _KIMLIK.match(kimlik):
        return None
    portlar = izden_portlar(_metin(ham.get("agdan_gorunen_iz")))
    if not portlar:
        return None
    siddet = ham.get("siddet") if ham.get("siddet") in _SIDDET_SIRASI else "DUSUK"
    return YeniTehdit(kimlik, _metin(ham.get("urun")), _metin(ham.get("ozet")), _metin(ham.get("onlem")), siddet, portlar)


def yukle(yol: str) -> list[YeniTehdit]:
    """Read the file; any problem gives an empty list."""
    try:
        with open(yol, "rb") as f:
            icerik = f.read(MAKS_BAYT + 1)
        if len(icerik) > MAKS_BAYT:
            return []
        veri = json.loads(icerik.decode("utf-8"))
    except (OSError, ValueError):
        return []
    kayitlar = veri.get("kayitlar") if isinstance(veri, dict) else None
    if not isinstance(kayitlar, list):
        return []
    sonuc = [k for k in map(kayit_ayristir, kayitlar[:MAKS_KAYIT]) if k]
    return sonuc


def _sinirla(siddet: str) -> str:
    return _SIDDET_SIRASI[min(_SIDDET_SIRASI.index(siddet), _SIDDET_SIRASI.index(MAKS_SIDDET))]


def uyarilar(kayitlar: Iterable[YeniTehdit], gorunen_portlar: Iterable[int], ip: str = "-") -> list[ThreatAlert]:
    """Informational alerts for records whose port footprint is among the ports seen on the network."""
    gorunen = set(gorunen_portlar)
    sonuc = []
    for k in kayitlar:
        ortak = sorted(k.portlar & gorunen)
        if not ortak:
            continue
        aciklama = f"{k.kimlik} ({k.urun}): {k.ozet} Önlem: {k.onlem}".strip()
        sonuc.append(ThreatAlert(
            ip=ip,
            attack_type=f"BILGI: {k.kimlik}",
            severity=_sinirla(k.siddet),
            description=aciklama[:MAKS_METIN],
            packet_count=0,
            target_ports=ortak,
        ))
    return sonuc


class YeniTehditIzleyici:
    """Keeps the downloaded records fresh and says which ones an incoming port concerns."""

    def __init__(self, klasor: str, adres: str = ADRES, saat: Callable[[], float] = time.time) -> None:
        self.klasor = klasor
        self.adres = adres
        self._saat = saat
        self._kayitlar: list[YeniTehdit] = []
        self._bildirilen: dict[int, float] = {}

    def _yol(self) -> str:
        return os.path.join(self.klasor, DOSYA)

    def _eski_mi(self) -> bool:
        try:
            return time.time() - os.path.getmtime(self._yol()) > YENILEME_SN
        except OSError:
            return True

    def guncelle(self) -> None:
        """Download the file when it is older than 12 hours; a bad download changes nothing."""
        if self._eski_mi():
            try:
                os.makedirs(self.klasor, exist_ok=True)
                yanit = requests.get(self.adres, timeout=INDIRME_ZAMAN_ASIMI)
                yanit.raise_for_status()
                if len(yanit.content) > MAKS_BAYT:
                    raise OSError(f"dosya cok buyuk ({len(yanit.content)} bayt)")
                gecici = self._yol() + ".tmp"
                with open(gecici, "wb") as f:
                    f.write(yanit.content)
                if not yukle(gecici):
                    os.remove(gecici)
                    raise ValueError("gecerli kayit yok")
                os.replace(gecici, self._yol())
            except (requests.RequestException, OSError, ValueError) as exc:
                print(f"[!] Yeni tehdit verisi indirilemedi: {exc}")
        self._kayitlar = yukle(self._yol())
        print(f"[+] Yeni tehdit verisi: {len(self._kayitlar)} kayit ag uzerinden eslestirilebiliyor.")

    def kontrol(self, portlar: Iterable[int]) -> list[tuple[int, int, list[str]]]:
        """``(port, record count, a few examples)`` for ports not reported in the last day."""
        simdi = self._saat()
        sonuc = []
        for port in sorted(set(portlar)):
            if simdi - self._bildirilen.get(port, -BILDIRIM_ARALIGI_SN) < BILDIRIM_ARALIGI_SN:
                continue
            eslesen = [k for k in self._kayitlar if port in k.portlar]
            if not eslesen:
                continue
            self._bildirilen[port] = simdi
            eslesen.sort(key=lambda k: _SIDDET_SIRASI.index(k.siddet), reverse=True)
            ornekler = [f"{k.kimlik} ({k.urun[:60]})" for k in eslesen[:ORNEK_SAYISI]]
            sonuc.append((port, len(eslesen), ornekler))
        return sonuc
