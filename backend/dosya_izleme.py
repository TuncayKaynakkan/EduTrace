"""Watch for new executables, documents and archives and check them against a local hash list.

What it does:
- Watches every fixed drive, and every removable drive the moment it is plugged in, for
  new files of the risky types below, whatever their source (download, USB stick,
  Bluetooth, copy and paste).
- Hashes a new file (SHA-256) once it has stopped growing and looks the hash up in a
  list of known-bad hashes that lives on this machine.

Safety rules:
- Off by default; it only runs after the user switches it on in the dashboard.
- Only the hash is ever used. File contents and hashes never leave the machine, there is
  no network access in this module at all.
- A match is an alert and nothing else: it never deletes, moves or blocks anything.
  Moving a file to quarantine is a separate step the user confirms.
- Only the hash list decides. Without an entry for a file's hash nothing is reported, so a
  missing or empty list means silence, not a false alarm.
"""

from __future__ import annotations

import os
import queue
import re
import threading
import time
from collections import deque
from dataclasses import asdict, dataclass
from hashlib import sha256
from typing import Any, Callable, Iterable

# Types that can run code or carry it in. Plain documents and images are left out on purpose:
# looking at everything would cost CPU and produce noise for no gain.
CALISTIRILABILIR = frozenset({
    ".exe", ".dll", ".msi", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".jar", ".lnk", ".hta", ".cpl", ".msp", ".reg",
})
BELGE_ARSIV = frozenset({
    ".docm", ".xlsm", ".pptm", ".dotm", ".xlam", ".doc", ".xls", ".ppt", ".rtf", ".pdf",
    ".zip", ".rar", ".7z", ".iso", ".img", ".cab", ".gz", ".tar",
})
IZLENEN_UZANTILAR = CALISTIRILABILIR | BELGE_ARSIV

# On a fixed drive these top-level folders are Windows' own and change constantly
HARIC_KOK_KLASORLER = frozenset({
    "windows", "program files", "program files (x86)", "$recycle.bin", "system volume information",
})
# Skipped on every drive, removable ones included
HARIC_KLASORLER = frozenset({"node_modules", ".git", "__pycache__", "$recycle.bin", "system volume information"})

MAKS_DOSYA_BAYT = 256 * 1024 * 1024  # larger files are skipped: hashing them would stall the machine
OKUMA_PARCASI = 1024 * 1024
KARARLILIK_BEKLEME_SN = 1.5
KARARLILIK_DENEME = 20  # ~30 s: a slow download keeps growing, so give up on it for now
KUYRUK_BOYUTU = 2000
MAKS_ILK_TARAMA = 5000  # files looked at when a removable drive is plugged in
SURUCU_KONTROL_SN = 5.0
SON_UYARI_SAYISI = 100
TEKRAR_BEKLEME_SN = 60.0  # the same file is not re-hashed more often than this

MAKS_LISTE_BAYT = 64 * 1024 * 1024
MAKS_HASH = 2_000_000
_HASH = re.compile(r"\b[0-9a-fA-F]{64}\b")

# The standard antivirus test file. Harmless, and always known so the user can check that
# the feature works (see docs); the hash is of the 68-byte EICAR string.
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
EICAR_ADI = "EICAR test dosyası"


@dataclass(frozen=True)
class DosyaUyarisi:
    """A file whose hash is on the known-bad list."""

    yol: str
    ad: str
    sha256: str
    tespit: str
    kaynak: str  # "surucu" (removable drive) or "disk"
    zaman: float

    def sozluk(self) -> dict[str, Any]:
        return asdict(self)


def izlenen_dosya_mi(yol: str) -> bool:
    """Cheap check by extension, safe to run on every file system event."""
    return os.path.splitext(yol)[1].lower() in IZLENEN_UZANTILAR


def haric_mi(yol: str, haric_yollar: Iterable[str] = (), cikarilabilir: bool = False) -> bool:
    """True for Windows' own folders, build/cache folders and EduTrace's own data (quarantine)."""
    normal = os.path.normcase(os.path.abspath(yol))
    for h in haric_yollar:
        h = os.path.normcase(os.path.abspath(h))
        if normal == h or normal.startswith(h + os.sep):
            return True
    # Components are read from the raw text so Windows and POSIX style paths behave the same
    parcalar = [p for p in re.split(r"[\\/]+", yol.lower()) if p]
    if parcalar and re.fullmatch(r"[a-z]:", parcalar[0]):
        parcalar = parcalar[1:]
    if any(p in HARIC_KLASORLER for p in parcalar[:-1]):
        return True
    return bool(not cikarilabilir and len(parcalar) > 1 and parcalar[0] in HARIC_KOK_KLASORLER)


def sha256_dosya(yol: str, maks_bayt: int = MAKS_DOSYA_BAYT) -> str | None:
    """SHA-256 of a file; None when it is too large, vanished or cannot be read."""
    try:
        if os.path.getsize(yol) > maks_bayt:
            return None
        h = sha256()
        with open(yol, "rb") as f:
            while parca := f.read(OKUMA_PARCASI):
                h.update(parca)
        return h.hexdigest()
    except OSError:
        return None


class ZararliHashler:
    """Known-bad SHA-256 values loaded from local text files (one hash per line, ``#`` comments).

    A line may carry more after the hash (a name, a CSV row): only the 64 hex digits count.
    """

    def __init__(self) -> None:
        self._hashler: dict[str, str] = {EICAR_SHA256: EICAR_ADI}
        self._kilit = threading.Lock()

    def __len__(self) -> int:
        with self._kilit:
            return len(self._hashler)

    def yukle(self, yollar: Iterable[str]) -> int:
        """Read the files (a missing or broken one is skipped); returns how many entries are known."""
        yeni: dict[str, str] = {EICAR_SHA256: EICAR_ADI}
        for yol in yollar:
            try:
                if os.path.getsize(yol) > MAKS_LISTE_BAYT:
                    continue
                with open(yol, encoding="utf-8", errors="replace") as f:
                    for satir in f:
                        satir = satir.strip()
                        if not satir or satir.startswith("#"):
                            continue
                        m = _HASH.search(satir)
                        if m and len(yeni) < MAKS_HASH:
                            yeni.setdefault(m.group(0).lower(), "Bilinen zararlı yazılım")
            except OSError:
                continue
        with self._kilit:
            self._hashler = yeni
            return len(yeni)

    def bul(self, hash_hex: str) -> str | None:
        with self._kilit:
            return self._hashler.get(hash_hex.lower())


class DosyaIzleyici:
    """Checks new files; the source of file events is plugged in separately (see ``WatchdogKaynagi``)."""

    def __init__(
        self,
        hashler: ZararliHashler,
        uyari_geri_cagrisi: Callable[[DosyaUyarisi], None],
        haric_yollar: Iterable[str] = (),
        saat: Callable[[], float] = time.time,
        bekle: Callable[[float], None] = time.sleep,
    ) -> None:
        self.hashler = hashler
        self._uyari = uyari_geri_cagrisi
        self._haric = tuple(haric_yollar)
        self._saat = saat
        self._bekle = bekle
        self._kuyruk: queue.Queue[tuple[str, str]] = queue.Queue(KUYRUK_BOYUTU)
        self._son_bakilan: dict[str, float] = {}
        self._kilit = threading.Lock()
        self.taranan = 0
        self.uyarilar: deque[DosyaUyarisi] = deque(maxlen=SON_UYARI_SAYISI)
        self._calisiyor = threading.Event()
        self._is_parcacigi: threading.Thread | None = None
        self.kaynak: Any = None

    # --- feeding -------------------------------------------------------------------------
    def dosya_goruldu(self, yol: str, kaynak: str = "disk") -> bool:
        """Queue a path from a file event; False when it is ignored or the queue is full."""
        if not self._calisiyor.is_set() or not izlenen_dosya_mi(yol):
            return False
        if haric_mi(yol, self._haric, cikarilabilir=(kaynak == "surucu")):
            return False
        try:
            self._kuyruk.put_nowait((yol, kaynak))
            return True
        except queue.Full:
            return False

    def surucu_tara(self, kok: str, kaynak: str = "surucu") -> int:
        """Queue the risky files already on a drive that was just plugged in."""
        sayac = 0
        for klasor, alt, dosyalar in os.walk(kok):
            alt[:] = [a for a in alt if a.lower() not in HARIC_KLASORLER]
            for ad in dosyalar:
                if sayac >= MAKS_ILK_TARAMA:
                    return sayac
                if self.dosya_goruldu(os.path.join(klasor, ad), kaynak):
                    sayac += 1
        return sayac

    # --- checking ------------------------------------------------------------------------
    def _kararli_mi(self, yol: str) -> bool:
        """Wait until the size stops changing (a download or copy still writing)."""
        onceki = -1
        for _ in range(KARARLILIK_DENEME):
            try:
                boyut = os.path.getsize(yol)
            except OSError:
                return False
            if boyut == onceki:
                return True
            onceki = boyut
            self._bekle(KARARLILIK_BEKLEME_SN)
        return False

    def kontrol_et(self, yol: str, kaynak: str = "disk") -> DosyaUyarisi | None:
        """Hash one file and look it up; reports through the callback and returns the alert."""
        simdi = self._saat()
        with self._kilit:
            if simdi - self._son_bakilan.get(yol, -TEKRAR_BEKLEME_SN) < TEKRAR_BEKLEME_SN:
                return None
            self._son_bakilan[yol] = simdi
            if len(self._son_bakilan) > 5000:
                for eski in [k for k, v in self._son_bakilan.items() if simdi - v >= TEKRAR_BEKLEME_SN]:
                    del self._son_bakilan[eski]
        if not self._kararli_mi(yol):
            return None
        hash_hex = sha256_dosya(yol)
        if hash_hex is None:
            return None
        with self._kilit:
            self.taranan += 1
        tespit = self.hashler.bul(hash_hex)
        if tespit is None:
            return None
        uyari = DosyaUyarisi(yol, os.path.basename(yol), hash_hex, tespit, kaynak, simdi)
        with self._kilit:
            self.uyarilar.append(uyari)
        try:
            self._uyari(uyari)
        except Exception as exc:  # noqa: BLE001  a failing listener must not stop the watcher
            print(f"[!] Dosya uyarisi iletilemedi: {type(exc).__name__}: {exc}")
        return uyari

    def _calis(self) -> None:
        while self._calisiyor.is_set():
            try:
                yol, kaynak = self._kuyruk.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                self.kontrol_et(yol, kaynak)
            except Exception as exc:  # noqa: BLE001
                print(f"[!] Dosya kontrolu basarisiz: {type(exc).__name__}: {exc}")

    # --- lifecycle -----------------------------------------------------------------------
    @property
    def calisiyor(self) -> bool:
        return self._calisiyor.is_set()

    def baslat(self, kaynak: Any = None) -> None:
        """Start the worker; ``kaynak`` (a ``WatchdogKaynagi``) starts feeding it files."""
        if self._calisiyor.is_set():
            return
        self._calisiyor.set()
        self._is_parcacigi = threading.Thread(target=self._calis, name="dosya-izleyici", daemon=True)
        self._is_parcacigi.start()
        self.kaynak = kaynak
        if kaynak is not None:
            kaynak.baslat(self)

    def durdur(self) -> None:
        self._calisiyor.clear()
        if self.kaynak is not None:
            self.kaynak.durdur()
            self.kaynak = None
        while True:
            try:
                self._kuyruk.get_nowait()
            except queue.Empty:
                break


def surucu_listesi() -> tuple[list[str], list[str]]:
    """(fixed drive roots, removable drive roots) as Windows reports them."""
    import psutil

    sabit, cikarilabilir = [], []
    for p in psutil.disk_partitions(all=False):
        secenekler = (p.opts or "").lower()
        if "cdrom" in secenekler or not os.path.isdir(p.mountpoint):
            continue
        (cikarilabilir if "removable" in secenekler else sabit).append(p.mountpoint)
    return sabit, cikarilabilir


class WatchdogKaynagi:
    """File events from the ``watchdog`` package plus a poller that notices plugged-in drives."""

    def __init__(self, surucu_okuyucu: Callable[[], tuple[list[str], list[str]]] = surucu_listesi) -> None:
        self._okuyucu = surucu_okuyucu
        self._izleyici: DosyaIzleyici | None = None
        self._gozlemci: Any = None
        self._izlenen: dict[str, Any] = {}
        self._dur = threading.Event()
        self._yoklayici: threading.Thread | None = None

    def _kur(self, kok: str, kaynak: str) -> None:
        if kok in self._izlenen or self._gozlemci is None or self._izleyici is None:
            return
        from watchdog.events import FileSystemEventHandler

        izleyici = self._izleyici

        class _Isleyici(FileSystemEventHandler):
            def on_created(self, olay: Any) -> None:
                if not olay.is_directory:
                    izleyici.dosya_goruldu(str(olay.src_path), kaynak)

            def on_moved(self, olay: Any) -> None:  # a browser renames "x.crdownload" to "x.exe"
                if not olay.is_directory:
                    izleyici.dosya_goruldu(str(olay.dest_path), kaynak)

        try:
            self._izlenen[kok] = self._gozlemci.schedule(_Isleyici(), kok, recursive=True)
        except OSError as exc:
            print(f"[!] {kok} izlenemedi: {exc}")

    def _yokla(self) -> None:
        while not self._dur.is_set():
            try:
                sabit, cikarilabilir = self._okuyucu()
            except Exception as exc:  # noqa: BLE001
                print(f"[!] Surucu listesi okunamadi: {type(exc).__name__}: {exc}")
                sabit, cikarilabilir = [], []
            for kok in sabit:
                self._kur(kok, "disk")
            for kok in cikarilabilir:
                yeni = kok not in self._izlenen
                self._kur(kok, "surucu")
                if yeni and self._izleyici is not None:
                    self._izleyici.surucu_tara(kok)
            # A drive that was unplugged
            for kok in [k for k in self._izlenen if k not in sabit and k not in cikarilabilir]:
                try:
                    self._gozlemci.unschedule(self._izlenen.pop(kok))
                except (KeyError, OSError, ValueError):
                    pass
            self._dur.wait(SURUCU_KONTROL_SN)

    def baslat(self, izleyici: DosyaIzleyici) -> None:
        from watchdog.observers import Observer

        self._izleyici = izleyici
        self._dur.clear()
        self._gozlemci = Observer()
        self._gozlemci.start()
        self._yoklayici = threading.Thread(target=self._yokla, name="surucu-yoklayici", daemon=True)
        self._yoklayici.start()

    def durdur(self) -> None:
        self._dur.set()
        gozlemci, self._gozlemci = self._gozlemci, None
        self._izlenen.clear()
        if gozlemci is not None:
            gozlemci.stop()
            gozlemci.join(timeout=5)


def watchdog_var_mi() -> bool:
    try:
        import watchdog.observers  # noqa: F401
    except ImportError:
        return False
    return True
