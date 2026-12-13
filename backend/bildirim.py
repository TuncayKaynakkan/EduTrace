"""Windows toast notification when an attack is stopped (free edition).

The engine runs elevated in the user's own desktop session, so it can raise a
toast through the built-in Windows Runtime API from PowerShell; no extra
package is needed. The text is built from values the engine controls (an IP, an
attack type), but it is still escaped for XML and passed to PowerShell as an
encoded command, so no character can end up as code.

Toasts are rate-limited: a scan raises dozens of alerts in a minute and one
notification per address is enough.
"""

from __future__ import annotations

import base64
import subprocess
import sys
import threading
import time
from typing import Any, Callable
from xml.sax.saxutils import escape

ANAHTAR = "bildirim_acik"
IP_BEKLEME_SN = 300  # the same address notifies once per 5 minutes
GENEL_BEKLEME_SN = 10  # and no two toasts closer than this
ZAMAN_ASIMI_SN = 15
# Windows PowerShell's own AppUserModelID: a toast needs a registered app to show under
UYGULAMA_KIMLIGI = r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe"
BASLIK = "EduTrace"
MAKS_SATIR = 160


def _temizle(metin: str) -> str:
    """One short printable line: no control characters, no markup, bounded length."""
    satir = "".join(c if c.isprintable() else " " for c in str(metin)).strip()
    return escape(satir[:MAKS_SATIR])


def toast_betigi(baslik: str, mesaj: str) -> str:
    """PowerShell source that shows one two-line toast."""
    xml = (
        '<toast><visual><binding template="ToastGeneric">'
        f"<text>{_temizle(baslik)}</text><text>{_temizle(mesaj)}</text>"
        "</binding></visual></toast>"
    )
    # Single-quoted PowerShell string: only the quote itself needs doubling
    xml = xml.replace("'", "''")
    return (
        "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null\n"
        "[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null\n"
        "$x = New-Object Windows.Data.Xml.Dom.XmlDocument\n"
        f"$x.LoadXml('{xml}')\n"
        "$t = [Windows.UI.Notifications.ToastNotification]::new($x)\n"
        f"[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{UYGULAMA_KIMLIGI}').Show($t)\n"
    )


def _powershell_calistir(betik: str) -> bool:
    kodlu = base64.b64encode(betik.encode("utf-16-le")).decode("ascii")
    sonuc = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
         "-EncodedCommand", kodlu],
        capture_output=True, timeout=ZAMAN_ASIMI_SN, check=False, shell=False,
        # No console window: a flashing black box is worse than no notification
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    return sonuc.returncode == 0


class BildirimGonderici:
    """Rate-limited toast sender with an on/off switch kept in the settings file."""

    def __init__(
        self,
        ayarlar: Any,
        calistir: Callable[[str], bool] = _powershell_calistir,
        saat: Callable[[], float] = time.monotonic,
        windows_mu: bool | None = None,
    ) -> None:
        self._ayarlar = ayarlar
        self._calistir = calistir
        self._saat = saat
        self._windows = sys.platform == "win32" if windows_mu is None else windows_mu
        self._kilit = threading.Lock()
        self._ip_son: dict[str, float] = {}
        self._genel_son: float | None = None

    @property
    def acik(self) -> bool:
        return bool(self._ayarlar.al(ANAHTAR, True))

    def ayarla(self, acik: bool) -> None:
        self._ayarlar.guncelle({ANAHTAR: bool(acik)})

    def _izin_ver(self, ip: str) -> bool:
        simdi = self._saat()
        with self._kilit:
            if self._genel_son is not None and simdi - self._genel_son < GENEL_BEKLEME_SN:
                return False
            if simdi - self._ip_son.get(ip, -IP_BEKLEME_SN) < IP_BEKLEME_SN:
                return False
            self._genel_son = simdi
            self._ip_son[ip] = simdi
            # Forget addresses that are long past their wait
            for eski in [k for k, v in self._ip_son.items() if simdi - v >= IP_BEKLEME_SN]:
                if eski != ip:
                    del self._ip_son[eski]
        return True

    def saldiri(self, ip: str, saldiri_turu: str, engellendi: bool, dil: str = "tr") -> bool:
        """Notify about an attack; ``False`` when nothing was shown (off, throttled, not Windows)."""
        if not self._windows or not self.acik or not self._izin_ver(ip):
            return False
        if dil == "en":
            baslik = "EduTrace: attack blocked" if engellendi else "EduTrace: attack detected"
            mesaj = f"{saldiri_turu} from {ip}"
        else:
            baslik = "EduTrace: saldırı engellendi" if engellendi else "EduTrace: saldırı tespit edildi"
            mesaj = f"{ip} adresinden {saldiri_turu}"
        return self._goster(baslik, mesaj)

    def dosya(self, ad: str, tespit: str, dil: str = "tr") -> bool:
        """Notify about a known-bad file; the same file name notifies once per 5 minutes."""
        if not self._windows or not self.acik or not self._izin_ver("dosya:" + ad.lower()):
            return False
        if dil == "en":
            return self._goster("EduTrace: suspicious file", f"{ad}: {tespit}")
        return self._goster("EduTrace: şüpheli dosya", f"{ad}: {tespit}")

    def deneme(self, dil: str = "tr") -> bool:
        """Test toast for the settings screen; ignores the switch and the rate limit."""
        if not self._windows:
            return False
        if dil == "en":
            return self._goster("EduTrace", "Notifications are working.")
        return self._goster("EduTrace", "Bildirimler çalışıyor.")

    def _goster(self, baslik: str, mesaj: str) -> bool:
        try:
            return bool(self._calistir(toast_betigi(baslik, mesaj)))
        except (OSError, subprocess.SubprocessError) as exc:
            # A missing toast must never get in the way of the response to an attack
            print(f"[!] Windows bildirimi gosterilemedi: {type(exc).__name__}: {exc}")
            return False
