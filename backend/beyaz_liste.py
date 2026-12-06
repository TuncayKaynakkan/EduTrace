"""User whitelist: addresses whose alerts are ignored (free edition).

A home router, a NAS or a colleague's laptop can look like a scanner. The user
tells EduTrace once that an address is known and its alerts stop. Entries are
single IPs or CIDR networks and live in the admin-only settings file.

A whitelist entry switches detection off for those addresses, so the list is
kept small and narrow: a network wider than ``EN_GENIS_ONEK`` is refused, or one
typo (``0.0.0.0/0``) would blind the whole engine.
"""

from __future__ import annotations

import ipaddress
import threading
import time
from typing import Any

ANAHTAR = "beyaz_liste"
MAKS_KAYIT = 200
MAKS_NOT = 80
# Widest network accepted: a private /8 (10.0.0.0/8) is the largest a user plausibly means
EN_GENIS_ONEK = {4: 8, 6: 32}

Ag = ipaddress.IPv4Network | ipaddress.IPv6Network


class BeyazListeHatasi(ValueError):
    """The entry cannot be added; the message is shown to the user."""


def _ag_coz(girdi: str) -> Ag:
    """Parse one IP or CIDR into its canonical network, or raise ``BeyazListeHatasi``."""
    if not isinstance(girdi, str) or not girdi.strip():
        raise BeyazListeHatasi("Adres bos olamaz.")
    metin = girdi.strip()
    if len(metin) > 64 or any(c.isspace() for c in metin):
        raise BeyazListeHatasi("Gecersiz adres.")
    try:
        ag = ipaddress.ip_network(metin, strict=False)
    except ValueError:
        raise BeyazListeHatasi(f"'{metin[:40]}' gecerli bir IP ya da CIDR degil.") from None
    # ::ffff:1.2.3.4 is the IPv4 host; keep one spelling so it matches either way
    if isinstance(ag, ipaddress.IPv6Network) and ag.prefixlen >= 96:
        eslenik = ag.network_address.ipv4_mapped
        if eslenik is not None:
            ag = ipaddress.ip_network(f"{eslenik}/{ag.prefixlen - 96}", strict=False)
    if ag.prefixlen < EN_GENIS_ONEK[ag.version]:
        raise BeyazListeHatasi(
            f"/{ag.prefixlen} cok genis bir ag; en fazla /{EN_GENIS_ONEK[ag.version]} kabul edilir."
        )
    return ag


def _metin(ag: Ag) -> str:
    """Stored spelling: a single host is the bare address, not ``1.2.3.4/32``."""
    return str(ag.network_address) if ag.num_addresses == 1 else str(ag)


def _ip_coz(ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        nesne = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return None
    if isinstance(nesne, ipaddress.IPv6Address) and nesne.ipv4_mapped is not None:
        return nesne.ipv4_mapped
    return nesne


class BeyazListe:
    """The whitelist, backed by a settings object with ``al`` and ``guncelle``."""

    def __init__(self, ayarlar: Any, saat: Any = time.time) -> None:
        self._ayarlar = ayarlar
        self._saat = saat
        self._kilit = threading.Lock()
        self._aglar: list[Ag] = []
        self._yukle()

    def _kayitlar(self) -> list[dict[str, Any]]:
        ham = self._ayarlar.al(ANAHTAR, [])
        return [k for k in ham if isinstance(k, dict) and isinstance(k.get("girdi"), str)] if isinstance(ham, list) else []

    def _yukle(self) -> None:
        aglar: list[Ag] = []
        for kayit in self._kayitlar():
            try:
                aglar.append(_ag_coz(kayit["girdi"]))
            except BeyazListeHatasi:
                # A hand-edited or older file must not stop the engine
                continue
        self._aglar = aglar

    def listele(self) -> list[dict[str, Any]]:
        with self._kilit:
            return [
                {"girdi": k["girdi"], "zaman": k.get("zaman", 0), "not": str(k.get("not", ""))[:MAKS_NOT]}
                for k in self._kayitlar()
            ]

    def icerir(self, ip: str) -> bool:
        """Whether alerts for ``ip`` are ignored."""
        nesne = _ip_coz(ip)
        if nesne is None:
            return False
        with self._kilit:
            return any(nesne.version == ag.version and nesne in ag for ag in self._aglar)

    def ekle(self, girdi: str, not_: str = "") -> dict[str, Any]:
        """Add an entry; returns its record. Raises ``BeyazListeHatasi`` when refused."""
        ag = _ag_coz(girdi)
        metin = _metin(ag)
        with self._kilit:
            kayitlar = self._kayitlar()
            if any(k["girdi"] == metin for k in kayitlar):
                raise BeyazListeHatasi(f"{metin} zaten beyaz listede.")
            if len(kayitlar) >= MAKS_KAYIT:
                raise BeyazListeHatasi(f"Beyaz liste en fazla {MAKS_KAYIT} kayit tutar.")
            kayit = {"girdi": metin, "zaman": self._saat(), "not": str(not_ or "").strip()[:MAKS_NOT]}
            self._ayarlar.guncelle({ANAHTAR: kayitlar + [kayit]})
        self._yukle()
        return kayit

    def cikar(self, girdi: str) -> bool:
        """Remove an entry; ``False`` when it was not listed."""
        try:
            metin = _metin(_ag_coz(girdi))
        except BeyazListeHatasi:
            # An entry the parser now refuses (an old file) can still be removed as written
            metin = str(girdi).strip()
        with self._kilit:
            kayitlar = self._kayitlar()
            kalan = [k for k in kayitlar if k["girdi"] != metin]
            if len(kalan) == len(kayitlar):
                return False
            self._ayarlar.guncelle({ANAHTAR: kalan or None})
        self._yukle()
        return True
