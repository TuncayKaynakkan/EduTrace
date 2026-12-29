"""Quarantine for files the watcher flagged: move out of the way, keep intact, undo on request.

Rules:
- Only runs when the user asks (a button in the dashboard); nothing is ever moved automatically.
- The file is copied into the quarantine folder under a harmless name (``.karantina``, so it
  cannot be opened or run by accident), the copy is checked against the hash, and only then
  is the original removed. If any step fails the original stays where it was.
- The hash is checked again right before the move: if the file changed since the alert, it
  is left alone.
- Restoring puts the file back at its original path and never overwrites anything.
- The engine is elevated and the folder is often user-writable: if the folder now resolves
  somewhere else (swapped for a junction or symlink), nothing is restored.
"""

from __future__ import annotations

import os
import secrets
import shutil
import time
from typing import Any

from dosya_izleme import sha256_dosya

UZANTI = ".karantina"


class KarantinaHatasi(Exception):
    """A quarantine step was refused or failed; the message is safe to show the user."""


class Karantina:
    def __init__(self, klasor: str, kayitlar: Any) -> None:
        self.klasor = klasor
        self._kayitlar = kayitlar  # GizliAyarlar: id -> record

    def listele(self) -> list[dict[str, Any]]:
        sonuc = [
            {"kimlik": k, **v}
            for k, v in self._kayitlar.hepsi().items()
            if isinstance(v, dict)
        ]
        sonuc.sort(key=lambda r: r.get("zaman", 0), reverse=True)
        return sonuc

    def al(self, yol: str, beklenen_hash: str, tespit: str = "") -> dict[str, Any]:
        """Move ``yol`` into quarantine if it still has the hash the alert reported."""
        if os.path.islink(yol) or not os.path.isfile(yol):
            raise KarantinaHatasi("Dosya bulunamadı.")
        if sha256_dosya(yol) != beklenen_hash.lower():
            raise KarantinaHatasi("Dosya uyarıdan sonra değişmiş; dokunulmadı.")
        kimlik = secrets.token_hex(8)
        hedef = os.path.join(self.klasor, kimlik + UZANTI)
        try:
            os.makedirs(self.klasor, exist_ok=True)
            shutil.copy2(yol, hedef)
            if sha256_dosya(hedef) != beklenen_hash.lower():
                raise KarantinaHatasi("Kopya doğrulanamadı; dosya yerinde bırakıldı.")
            os.remove(yol)
        except KarantinaHatasi:
            self._sil(hedef)
            raise
        except OSError as exc:
            # The original is still there (or only the copy exists): undo the copy
            self._sil(hedef)
            raise KarantinaHatasi(f"Dosya karantinaya alınamadı (kullanımda olabilir): {exc.strerror or exc}") from exc
        kayit = {
            "yol": yol, "ad": os.path.basename(yol), "sha256": beklenen_hash.lower(),
            "tespit": tespit, "zaman": time.time(),
            "klasor_gercek": self._gercek_klasor(yol),
        }
        self._kayitlar.guncelle({kimlik: kayit})
        return {"kimlik": kimlik, **kayit}

    def geri_al(self, kimlik: str) -> str:
        """Put a quarantined file back where it came from; returns that path."""
        kayit = self._kayitlar.al(kimlik)
        if not isinstance(kayit, dict) or not isinstance(kayit.get("yol"), str):
            raise KarantinaHatasi("Karantinada böyle bir kayıt yok.")
        kaynak = os.path.join(self.klasor, kimlik + UZANTI)
        hedef = kayit["yol"]
        if not os.path.isfile(kaynak):
            raise KarantinaHatasi("Karantina dosyası bulunamadı.")
        if sha256_dosya(kaynak) != kayit.get("sha256"):
            raise KarantinaHatasi("Karantina dosyası değişmiş; geri alınmadı.")
        if os.path.lexists(hedef):
            raise KarantinaHatasi("Eski konumda aynı adlı bir dosya var; üzerine yazılmadı.")
        if not os.path.isdir(os.path.dirname(hedef)):
            raise KarantinaHatasi("Eski klasör artık yok; geri alınamadı.")
        # Records from older versions have no resolved path: the folder must resolve to itself
        beklenen = kayit.get("klasor_gercek") or os.path.normcase(os.path.abspath(os.path.dirname(hedef)))
        if self._gercek_klasor(hedef) != beklenen:
            raise KarantinaHatasi("Eski klasör artık başka bir yere yönlendiriliyor; geri alınmadı.")
        try:
            shutil.copy2(kaynak, hedef)
            if sha256_dosya(hedef) != kayit.get("sha256"):
                self._sil(hedef)
                raise KarantinaHatasi("Kopya doğrulanamadı; geri alınmadı.")
            os.remove(kaynak)
        except OSError as exc:
            self._sil(hedef)
            raise KarantinaHatasi(f"Geri alınamadı: {exc.strerror or exc}") from exc
        self._kayitlar.guncelle({kimlik: None})
        return hedef

    @staticmethod
    def _gercek_klasor(yol: str) -> str:
        """Where the file's folder really is, with junctions and symlinks followed."""
        return os.path.normcase(os.path.realpath(os.path.dirname(yol)))

    @staticmethod
    def _sil(yol: str) -> None:
        try:
            os.remove(yol)
        except OSError:
            pass
