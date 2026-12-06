"""Engine log file: timestamped lines, size-limited with a few rotated copies.

The installed engine has no console (PyInstaller --noconsole), so its prints would be
lost. They go to ``engine.log`` instead. Without a limit that file would grow forever,
and without timestamps nobody could line a report up with what the user saw.
"""

from __future__ import annotations

import os
import threading
import time

MAKS_BAYT = 1024 * 1024
YEDEK_SAYISI = 3


class DonenGunluk:
    """File-like object (``write``/``flush``) that rotates ``yol`` once it passes ``MAKS_BAYT``."""

    def __init__(self, yol: str, maks_bayt: int = MAKS_BAYT, yedek: int = YEDEK_SAYISI) -> None:
        self.yol = yol
        self.maks_bayt = maks_bayt
        self.yedek = yedek
        self._kilit = threading.Lock()
        self._dosya = None
        self._yeni_satir = True
        self._ac()

    def _ac(self) -> None:
        os.makedirs(os.path.dirname(self.yol) or ".", exist_ok=True)
        self._dosya = open(self.yol, "a", encoding="utf-8", buffering=1)

    def _dondur(self) -> None:
        self._dosya.close()
        for i in range(self.yedek - 1, 0, -1):
            kaynak = f"{self.yol}.{i}"
            if os.path.exists(kaynak):
                os.replace(kaynak, f"{self.yol}.{i + 1}")
        os.replace(self.yol, f"{self.yol}.1")
        self._ac()

    # click.echo (Flask's start banner) checks these on the stream it is given.
    encoding = "utf-8"
    errors = "replace"

    def write(self, metin: str | bytes) -> int:
        # click.echo hands bytes to a stream without a ``buffer`` attribute; that crashed the
        # engine at start (1.3.3 install) because ``endswith("\n")`` rejects bytes.
        if isinstance(metin, (bytes, bytearray)):
            metin = bytes(metin).decode("utf-8", "replace")
        if not metin:
            return 0
        with self._kilit:
            try:
                if self._dosya.tell() > self.maks_bayt:
                    self._dondur()
                cikti = []
                for parca in metin.splitlines(keepends=True):
                    if self._yeni_satir and parca.strip():
                        cikti.append(time.strftime("%Y-%m-%d %H:%M:%S "))
                    cikti.append(parca)
                    self._yeni_satir = parca.endswith("\n")
                self._dosya.write("".join(cikti))
            except (OSError, ValueError):
                pass  # a full disk must never take the engine down
        return len(metin)

    def flush(self) -> None:
        with self._kilit:
            try:
                self._dosya.flush()
            except (OSError, ValueError):
                pass

    def isatty(self) -> bool:
        return False
