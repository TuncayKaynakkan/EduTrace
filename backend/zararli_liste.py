"""Download the known-bad SHA-256 list published by this repository.

The list is collected weekly from openly licensed research sources (see
``tools/zararli_ozet_topla.py``) and lives on its own branch. Only a download:
nothing about this machine or its files is sent. The user's own list
(``zararli_sha256.txt``) is a separate file and is never touched.
"""

from __future__ import annotations

import os
import re
import time

import requests

DOSYA = "zararli_sha256_indirilen.txt"
ADRES = "https://raw.githubusercontent.com/TuncayKaynakkan/EduTrace/tehdit-listesi/zararli_sha256.txt"
YENILEME_SN = 24 * 3600
INDIRME_ZAMAN_ASIMI = 30
MAKS_BAYT = 16 * 1024 * 1024
# The published list holds well over ten thousand entries; far fewer means a broken download
EN_AZ_KAYIT = 1000
_SATIR = re.compile(rb"^[0-9a-f]{64}\r?$", re.MULTILINE)


class ZararliListeIndirici:
    """Keeps the downloaded copy of the list fresh."""

    def __init__(self, klasor: str, adres: str = ADRES) -> None:
        self.klasor = klasor
        self.adres = adres

    def yol(self) -> str:
        return os.path.join(self.klasor, DOSYA)

    def _eski_mi(self) -> bool:
        try:
            return time.time() - os.path.getmtime(self.yol()) > YENILEME_SN
        except OSError:
            return True

    def guncelle(self) -> bool:
        """Download when older than a day; True if a new list was stored."""
        if not self._eski_mi():
            return False
        try:
            os.makedirs(self.klasor, exist_ok=True)
            yanit = requests.get(self.adres, timeout=INDIRME_ZAMAN_ASIMI)
            yanit.raise_for_status()
            icerik = yanit.content
            if len(icerik) > MAKS_BAYT:
                raise OSError(f"dosya cok buyuk ({len(icerik)} bayt)")
            if len(_SATIR.findall(icerik)) < EN_AZ_KAYIT:
                raise ValueError("gecerli liste degil")
            gecici = self.yol() + ".tmp"
            with open(gecici, "wb") as f:
                f.write(icerik)
            os.replace(gecici, self.yol())
            return True
        except (requests.RequestException, OSError, ValueError) as exc:
            print(f"[!] Zararli ozet listesi indirilemedi: {exc}")
            return False
