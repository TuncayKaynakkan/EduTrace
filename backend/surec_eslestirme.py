"""Tie a flagged file to the network: which running program is it, and who does it talk to?

Looks at running programs that have outgoing internet connections and reports the ones whose
executable is a file EduTrace flagged (same path, or the same SHA-256 under another name).

Rules:
- Read-only: nothing is terminated, blocked or changed. Ending a process stays a separate,
  user-driven action in the dashboard.
- Only programs outside Windows' own folders are hashed, and each executable at most once
  until it changes, so the check stays cheap.
- Private and loopback addresses are not "the internet" and are left out.
"""

from __future__ import annotations

import ipaddress
import os
from dataclasses import asdict, dataclass
from typing import Any, Callable, Iterable

from dosya_izleme import haric_mi, sha256_dosya

MAKS_SUREC = 2000
MAKS_ADRES = 10


@dataclass(frozen=True)
class SurecEslesmesi:
    pid: int
    ad: str
    yol: str
    sha256: str
    neden: str  # "ayni_yol" or "ayni_hash"
    uzak_adresler: tuple[str, ...]

    def sozluk(self) -> dict[str, Any]:
        d = asdict(self)
        d["uzak_adresler"] = list(self.uzak_adresler)
        return d


def internet_adresi_mi(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified)


def _psutil_surecleri() -> Iterable[tuple[int, str, str, list[str]]]:
    """(pid, name, exe, remote internet addresses) for every process that has some."""
    import psutil

    for p in psutil.process_iter(["pid", "name", "exe"]):
        try:
            adresler = sorted({
                c.raddr.ip for c in p.net_connections(kind="inet")
                if c.raddr and c.status == psutil.CONN_ESTABLISHED and internet_adresi_mi(c.raddr.ip)
            })
        except (psutil.Error, OSError):
            continue
        exe = p.info.get("exe") or ""
        if adresler and exe:
            yield p.info["pid"], p.info.get("name") or "", exe, adresler


class SurecEslestirici:
    def __init__(
        self,
        surecler: Callable[[], Iterable[tuple[int, str, str, list[str]]]] = _psutil_surecleri,
        hashle: Callable[[str], str | None] = sha256_dosya,
    ) -> None:
        self._surecler = surecler
        self._hashle = hashle
        self._onbellek: dict[str, tuple[float, int, str | None]] = {}

    def _hash(self, yol: str) -> str | None:
        try:
            st = os.stat(yol)
        except OSError:
            return None
        anahtar = (st.st_mtime, st.st_size)
        eski = self._onbellek.get(yol)
        if eski and eski[:2] == anahtar:
            return eski[2]
        h = self._hashle(yol)
        if len(self._onbellek) > 2000:
            self._onbellek.clear()
        self._onbellek[yol] = (*anahtar, h)
        return h

    def tara(self, supheli_yollar: Iterable[str], supheli_hashler: Iterable[str]) -> list[SurecEslesmesi]:
        yollar = {os.path.normcase(os.path.abspath(y)) for y in supheli_yollar if y}
        hashler = {h.lower() for h in supheli_hashler if h}
        if not yollar and not hashler:
            return []
        sonuc: list[SurecEslesmesi] = []
        for sira, (pid, ad, exe, adresler) in enumerate(self._surecler()):
            if sira >= MAKS_SUREC:
                break
            normal = os.path.normcase(os.path.abspath(exe))
            if normal in yollar:
                neden, h = "ayni_yol", self._hash(exe) or ""
            elif hashler and not haric_mi(exe):
                h = self._hash(exe) or ""
                if h not in hashler:
                    continue
                neden = "ayni_hash"
            else:
                continue
            sonuc.append(SurecEslesmesi(pid, ad[:100], exe, h, neden, tuple(adresler[:MAKS_ADRES])))
        return sonuc
