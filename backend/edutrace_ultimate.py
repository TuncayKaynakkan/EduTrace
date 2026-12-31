"""
EduTrace XDR Backend — Autonomous network threat detection and education engine.

Captures IPv4/IPv6 traffic via Scapy, detects anomalies with IsolationForest,
checks IPs against offline blocklists (Spamhaus DROP, Feodo Tracker), generates
educational reports via Gemini AI, and streams events to the Flutter dashboard
over Flask-SocketIO.
"""

from __future__ import annotations

import hmac
import importlib
import importlib.util
import os
import secrets
import socket
import subprocess
import sys
import threading
import time
import warnings
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from functools import wraps
from typing import Any

import ipaddress
import pandas as pd
import psutil
from dotenv import load_dotenv
from flask import Flask, request
from flask_socketio import SocketIO
from google import genai
from scapy.all import IP, IPv6, TCP, UDP, ICMP, ICMPv6EchoRequest, sniff
from sklearn.ensemble import IsolationForest

import firewall
from ayarlar import GizliAyarlar
from beyaz_liste import BeyazListe, BeyazListeHatasi
from bildirim import BildirimGonderici
from defender_sonuclari import son_tespitler as defender_son_tespitler
from dosya_izleme import DosyaIzleyici, WatchdogKaynagi, ZararliHashler, watchdog_var_mi
from gizli import GizliHata, coz, sifrele
from gunluk import DonenGunluk
from haftalik_ozet import BILGI, ozet_olustur, ozet_metni
from karantina import Karantina, KarantinaHatasi
from olay_gecmisi import SAKLAMA_GUN, OlayGecmisi
from olay_gruplama import olaylari_grupla
from olay_ozeti import olay_ozeti_istemi, varsayilan_olay_ozeti
from pro_kancalari import ProKancalari
from saldiri_bilgisi import SaldiriBilgisi
from yeni_tehditler import YeniTehditIzleyici
from zararli_liste import ZararliListeIndirici
from surec_eslestirme import SurecEslestirici
from threat_intel import TehditListeleri
from threat_rules import ThreatSignatureEngine, ThreatAlert

imza_motoru = ThreatSignatureEngine(window_seconds=60)

warnings.filterwarnings("ignore")


def _env_yukle() -> None:
    """Load .env from next to the engine exe or %PROGRAMDATA%\\EduTrace.

    The Gemini key the user enters in the panel is not read from here; it is
    kept DPAPI-encrypted in gizli.json (see gemini_anahtarini_hazirla).
    """
    adaylar = []
    if getattr(sys, "frozen", False):
        adaylar.append(os.path.join(os.path.dirname(sys.executable), ".env"))
    programdata = os.getenv("PROGRAMDATA")
    if programdata:
        adaylar.append(os.path.join(programdata, "EduTrace", ".env"))
    for yol in adaylar:
        if os.path.isfile(yol):
            load_dotenv(yol)
            break
    else:
        load_dotenv()


_env_yukle()

# noconsole/GUI modunda calisirken print cagrilarinin cokmesini onlemek icin log dosyasina yonlendir
if sys.stdout is None or sys.stderr is None:
    try:
        log_dir = os.path.join(os.getenv("PROGRAMDATA", "C:\\ProgramData"), "EduTrace")
        os.makedirs(log_dir, exist_ok=True)
        log_file = DonenGunluk(os.path.join(log_dir, "engine.log"))
        sys.stdout = log_file
        sys.stderr = log_file
    except Exception:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
        sys.stderr = open(os.devnull, "w", encoding="utf-8")

SNIFF_TIMEOUT = 3
PROCESS_SCAN_INTERVAL = 8
ML_RETRAIN_INTERVAL = 15
MIN_TRAINING_SAMPLES = 30
TRAFFIC_EMIT_COOLDOWN = 2.0
# One capture window never keeps more than this many packets or source IPs in memory:
# a flood (or forged sources) must not be able to exhaust the machine we protect.
MAKS_PENCERE_PAKET = 150_000
MAKS_PENCERE_IP = 5_000
# Detection counts as stalled when no capture window finished for this long
SAGLIK_ZAMAN_ASIMI = 30.0
SAGLIK_YAYIN_ARALIGI = 5.0
# A sample this broad is exactly what the ML alarm fires on; learning it as normal would
# teach the model to accept a slow scanner
EGITIM_MAX_PORT_SAYISI = 20
MAX_TRAINING_SAMPLES = 1000
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
GEMINI_TIMEOUT = 25
GEMINI_MAX_RETRIES = 3
def sunucu_adresi_sec(deger: str) -> str:
    """Bind address for the engine: loopback only.

    The engine runs on Flask's development server without TLS, so the auth token
    would cross the network in clear text. A non-loopback SERVER_HOST is ignored.
    """
    try:
        if ipaddress.ip_address(deger).is_loopback:
            return deger
    except ValueError:
        pass
    print(f"[!] SERVER_HOST={deger!r} yok sayildi: motor yalnizca yerel makinede dinler (127.0.0.1).")
    return "127.0.0.1"


SERVER_HOST = sunucu_adresi_sec(os.getenv("SERVER_HOST", "127.0.0.1"))
SERVER_PORT = int(os.getenv("SERVER_PORT", "5000"))
# Automatic firewall blocking and process termination are EduTrace Pro
# settings (see pro_kancalari.py), off by default so a false positive never
# cuts the user's connection or kills their program without them opting in.
KORUNAN_SURECLER = {
    "system", "system idle process", "csrss.exe", "wininit.exe", "winlogon.exe",
    "services.exe", "lsass.exe", "svchost.exe", "explorer.exe", "python.exe",
    "pythonw.exe", "flutter_application_1.exe", "edutrace.exe",
}

app = Flask(__name__)
_cors = os.getenv("CORS_ORIGINS")
socketio = SocketIO(
        app,
        cors_allowed_origins=_cors if _cors else None,
        async_mode="threading",
        # Connections stay provisional until the connect handler accepts the token
        always_connect=False,
)

# Per-run secret the dashboard must present; empty means every client is refused.
AUTH_TOKEN = ""
_yetkili_istemciler: set[str] = set()


def token_dosyasi_yolu() -> str:
    """Location of the token file the Flutter dashboard reads before connecting."""
    kok = os.getenv("PROGRAMDATA") or os.path.expanduser("~")
    return os.path.join(kok, "EduTrace", "auth.token")


def yetki_tokeni_olustur() -> str:
    """Create a fresh token and store it where only this user, admins and SYSTEM can read it.

    Returns "" when the file cannot be written: the panel could never learn the
    token, so the engine should not run (see ``__main__``).
    """
    token = secrets.token_urlsafe(32)
    yol = token_dosyasi_yolu()
    try:
        os.makedirs(os.path.dirname(yol), exist_ok=True)
        # Recreate the file ourselves: a file planted by another user would let its
        # owner rewrite the permissions and read the token.
        if os.path.exists(yol):
            os.remove(yol)
        os.close(os.open(yol, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        # Lock the empty file down before the secret is written into it
        if sys.platform == "win32":
            # Every user may read %PROGRAMDATA%\EduTrace, so drop inherited rights
            kullanici = os.getenv("USERNAME", "")
            sonuc = subprocess.run(
                ["icacls", yol, "/inheritance:r", "/grant:r",
                 f"{kullanici}:F", "*S-1-5-32-544:F", "*S-1-5-18:F"],
                capture_output=True, timeout=10, check=False, shell=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            if sonuc.returncode != 0:
                raise OSError(f"icacls basarisiz: {sonuc.stdout or sonuc.stderr}")
        with open(yol, "w", encoding="utf-8") as f:
            f.write(token)
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"[!] Yetki tokeni yazilamadi, panel baglanamayacak: {exc}")
        return ""
    return token


@socketio.on("connect")
def istemci_baglandi(auth: Any = None) -> None:
    """Accept only clients that present this run's token."""
    gelen = str(auth.get("token", "")) if isinstance(auth, dict) else ""
    if not AUTH_TOKEN or not hmac.compare_digest(gelen.encode(), AUTH_TOKEN.encode()):
        print(f"[!] Yetkisiz Socket.IO baglantisi reddedildi ({request.remote_addr})")
        raise ConnectionRefusedError("yetkisiz")
    _yetkili_istemciler.add(request.sid)
    socketio.emit("ai_durumu", ai_durumu(), to=request.sid)
    socketio.emit("motor_sagligi", motor_sagligi(), to=request.sid)


@socketio.on("disconnect")
def istemci_ayrildi(*_args: Any) -> None:
    _yetkili_istemciler.discard(request.sid)


def yetkili(handler):
    """Drop events from clients that did not authenticate (defence in depth)."""
    @wraps(handler)
    def sarmalayici(*args: Any, **kwargs: Any) -> Any:
        if request.sid not in _yetkili_istemciler:
            print(f"[!] Yetkisiz '{handler.__name__}' istegi yok sayildi.")
            return None
        return handler(*args, **kwargs)
    return sarmalayici

_background_executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="edutrace-api")
# A report waits up to GEMINI_TIMEOUT (longer on quota errors). Writing it and the API call
# each have their own pool, so neither can stall blocking and recording of the next attack
_rapor_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="edutrace-rapor")
_gemini_executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="edutrace-gemini")
_state_lock = threading.Lock()
_last_traffic_emit: dict[str, float] = {}
_last_threat_time: dict[str, float] = {}
_last_npcap_warn: float = 0.0
THREAT_COOLDOWN = 45.0
# Heartbeat of the detection loop; the panel shows protection as active only while it beats
SAGLIK: dict[str, Any] = {"son_dongu": time.time(), "hata": "", "asiri_yuk": False, "npcap_yok": False}
_isleniyor: set[str] = set()


def aktif_yerel_ip_bul() -> str:
    """Detect the active local IPv4 address used for outbound traffic."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
          sock.connect(("8.8.8.8", 80))
          return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"


AKTIF_IP = aktif_yerel_ip_bul()
BEYAZ_LISTE = ["127.0.0.1", "192.168.1.1", AKTIF_IP, "255.255.255.255"]
YEREL_ADRES_YENILEME = 60
# Public resolvers a spoofed flood could impersonate to get them blocked
KORUNAN_DNS = frozenset({
    "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220",
    "2606:4700:4700::1111", "2606:4700:4700::1001",
    "2001:4860:4860::8888", "2001:4860:4860::8844", "2620:fe::fe",
})


def yerel_adresleri_bul() -> set[str]:
    """Every IPv4/IPv6 address of this machine.

    An IPv6 host usually has several at once (stable, temporary privacy and
    link-local fe80:: addresses), and temporary ones rotate, so a single
    "our IP" is not enough to tell our own traffic apart.
    """
    adresler = {"127.0.0.1", "::1", AKTIF_IP}
    try:
        for liste in psutil.net_if_addrs().values():
            for adres in liste:
                if adres.family not in (socket.AF_INET, socket.AF_INET6):
                    continue
                try:
                    # Drop the "%12" zone index Windows appends to link-local addresses
                    adresler.add(ipaddress.ip_address(adres.address.split("%")[0]).compressed)
                except ValueError:
                    continue
    except OSError as exc:
        print(f"[!] Ag arayuzu adresleri okunamadi: {exc}")
    return adresler


YEREL_ADRESLER = yerel_adresleri_bul()
ENGELLENEN_IPLER: set[str] = set()
CURRENT_LANG = "tr"

yapay_zeka = IsolationForest(contamination="auto", random_state=42)
dinamik_egitim_havuzu: deque[dict[str, int]] = deque(maxlen=MAX_TRAINING_SAMPLES)


class EgiticiAsistanMotoru:
    """Generates educational threat reports using the Gemini API in Turkish or English."""

    def __init__(self) -> None:
        self.api_key = os.getenv("GEMINI_API_KEY", "")
        self.model_adi = GEMINI_MODEL
        self.client = genai.Client(api_key=self.api_key) if self.api_key else None
        if self.client:
          print(f"[+] AI Egitmen Aktif: {self.model_adi}")
        else:
          print("[!] GEMINI_API_KEY tanimli degil. AI raporlari dahili sablondan uretilecek.")

    def guncelle_api_key(self, yeni_key: str) -> bool:
        """Update Gemini API key at runtime."""
        self.api_key = yeni_key.strip()
        os.environ["GEMINI_API_KEY"] = self.api_key
        try:
            self.client = genai.Client(api_key=self.api_key) if self.api_key else None
            if self.client:
                print(f"[+] AI Egitmen API Anahtari Basariyla Guncellendi ({self.model_adi})")
                return True
        except Exception as exc:
            print(f"[!] Gemini Client baslatilamadi: {exc}")
            self.client = None
        return False

    def tavsiye_uret(
        self, uygulama_adi: str, hedef_ip: str, istihbarat: str, saldiri_turu: str = "Supheli Ag Taramasi",
        engellendi: bool = False,
    ) -> str:
        """Create an educational report for a threat in the active language.

        ``engellendi`` is true only when a firewall rule really went in.
        """
        if not self.client:
          return self._varsayilan_rapor(hedef_ip, saldiri_turu)

        if CURRENT_LANG == "en":
          if engellendi:
            durum = "Our system just blocked the following security threat with a firewall rule:"
            hasar_sorusu = "If this attack had not been blocked, what vulnerability or system compromise could have occurred?"
          else:
            durum = (
              "Our system just detected the following security threat. It was NOT blocked, so never "
              "say or imply that it was stopped:"
            )
            hasar_sorusu = "If this attack continues, what vulnerability or system compromise could occur?"
          prompt = f"""
You are EduTrace, an educational XDR assistant designed for university students and cybersecurity analysts.
{durum}

Detected Threat / Attack Type: {saldiri_turu}
Associated Application / Process: {uygulama_adi}
Offending IP Address: {hedef_ip}
Threat Intelligence: {istihbarat}

Please formulate an educational threat response report adhering strictly to this clear, technical format:
1. [Attack Analysis]: What exactly is {saldiri_turu} and what is the threat actor trying to accomplish?
2. [Potential Impact]: {hasar_sorusu}
3. [Prevention Strategy]: What specific network and endpoint hardening measures should be deployed to prevent future occurrences?
"""
        else:
          if engellendi:
            durum = "Sistemimiz az once su tehdidi guvenlik duvari kuraliyla engelledi:"
            hasar_sorusu = "Eger engellenmeseydi sistemde ne gibi bir zafiyet veya hasar olusurdu?"
          else:
            durum = (
              "Sistemimiz az once su tehdidi tespit etti. Tehdit ENGELLENMEDİ; durduruldugunu "
              "soyleme ya da ima etme:"
            )
            hasar_sorusu = "Bu saldiri surerse sistemde ne gibi bir zafiyet veya hasar olusabilir?"
          prompt = f"""
Sen EduTrace adinda, universite ogrencileri ve siber guvenlik analistleri icin tasarlanmis egitici bir XDR asistanisin.
{durum}

Tespit Edilen Saldiri Turu: {saldiri_turu}
Iliskili Uygulama: {uygulama_adi}
Tehlikeli IP Adresi: {hedef_ip}
Tehdit Istihbarati: {istihbarat}

Lutfen kullaniciya siber guvenlik egitimi vermek icin su net ve teknik formata uyarak yanit ver:
1. [Saldirinin Analizi]: {saldiri_turu} tam olarak nedir ve saldirgan bu yontemle neyi hedefliyor?
2. [Olasi Hasar]: {hasar_sorusu}
3. [Gelecek Onlemi]: Bu tur saldirilara karsi alinmasi gereken ag ve sistem guvenligi onlemleri nelerdir?
"""
        yanit = self._gemini_dene(prompt)
        if yanit is not None:
          return yanit
        return self._varsayilan_rapor(hedef_ip, saldiri_turu)

    def _gemini_dene(self, prompt: str) -> str | None:
        """Ask Gemini; None when it is unreachable so the caller can use its template."""
        for deneme in range(GEMINI_MAX_RETRIES):
          try:
            print(f"[*] Gemini API'ye istek gonderiliyor... (Deneme {deneme + 1}/{GEMINI_MAX_RETRIES})")
            future = _gemini_executor.submit(
              self.client.models.generate_content,
              model=self.model_adi,
              contents=prompt,
            )
            response = future.result(timeout=GEMINI_TIMEOUT)
            print("[+] Gemini yanit verdi!")
            return response.text or None

          except FuturesTimeoutError:
            print("[!] Gemini timeout!")
            break
          except Exception as exc:
            hata = str(exc)
            if "429" in hata or "RESOURCE_EXHAUSTED" in hata:
              bekleme = 30 * (deneme + 1)
              print(f"[!] Kota asildi. {bekleme} saniye bekleniyor...")
              time.sleep(bekleme)
            else:
              print(f"[!] Gemini Hatasi: {type(exc).__name__}: {exc}")
              break
        return None

    def olay_ozeti_uret(self, olay: dict[str, Any]) -> str:
        """One-paragraph summary of an incident, from the local template without a key."""
        if self.client:
            yanit = self._gemini_dene(olay_ozeti_istemi(olay, CURRENT_LANG))
            if yanit is not None:
                return yanit
        return varsayilan_olay_ozeti(olay, CURRENT_LANG)

    @staticmethod
    def _varsayilan_rapor(hedef_ip: str, saldiri_turu: str = "Supheli Ag Taramasi") -> str:
        """Return a fallback report when Gemini is unavailable."""
        ozel = saldiri_bilgisi.rapor(hedef_ip, saldiri_turu, CURRENT_LANG)
        if ozel is not None:
          return ozel
        if CURRENT_LANG == "en":
          return (
            f"EduTrace Autonomous Incident Report:\n\n"
            f"1. [Attack Diagnostics]: Detected '{saldiri_turu}' pattern targeting or originating from {hedef_ip}.\n"
            f"2. [Potential Impact]: Target ports and network services could be probed for unauthorized entry points.\n"
            f"3. [Prevention Strategy]: Restrict unused ports on firewall rules and enforce strong multi-factor authentication."
          )
        return (
          f"EduTrace Otomasyon Raporu:\n\n"
          f"1. [Saldiri Tehsisi]: {hedef_ip} adresinden '{saldiri_turu}' kalibi tespit edildi.\n"
          f"2. [Olasi Hasar]: Hedef portlar ve servisler taranarak sisteme yetkisiz erisim saglanabilirdi.\n"
          f"3. [Gelecek Onlemi]: Guvenlik duvarinda kullanilmayan portlari kapatin ve guclu kimlik dogrulama uygulayin."
        )



def _istihbarat_klasoru() -> str:
    """Where the blocklists are cached.

    The installed engine keeps them next to its exe (Program Files, admin-only
    writes) so a standard user cannot plant entries; source runs use ProgramData.
    """
    if getattr(sys, "frozen", False):
        return os.path.join(os.path.dirname(sys.executable), "intel")
    return os.path.join(os.getenv("PROGRAMDATA") or os.path.expanduser("~"), "EduTrace", "intel")


LISTE_KONTROL_ARALIGI = 3600


def istihbarat_sorgula(ip: str) -> dict[str, Any]:
    """Look an IP up in the local blocklists; nothing is sent over the network."""
    eslesmeler = tehdit_listeleri.kontrol_et(ip)
    return {
        "ip": ip,
        "istihbarat_skoru": len(eslesmeler),
        "kaynaklar": [f"{e.kaynak} ({e.detay})" for e in eslesmeler],
    }


def istihbarat_ozeti(rapor: dict[str, Any]) -> str:
    """One-line description of a lookup for logs and AI reports."""
    if rapor.get("kaynaklar"):
        return ", ".join(rapor["kaynaklar"])
    return "Bilinen tehdit listelerinde yok"


def tehdit_listesi_guncelleyici() -> None:
    """Keep the blocklists fresh; each list is only downloaded when older than 12 hours."""
    while True:
        tehdit_listeleri.guncelle()
        saldiri_bilgisi.guncelle()
        yeni_tehdit_izleyici.guncelle()
        time.sleep(LISTE_KONTROL_ARALIGI)


egitici_motor = EgiticiAsistanMotoru()
# Secrets entered in the panel, DPAPI-encrypted, file readable only by admins/SYSTEM
gizli_ayarlar = GizliAyarlar(
    os.path.join(os.getenv("PROGRAMDATA") or os.path.expanduser("~"), "EduTrace", "gizli.json")
)


def eski_gemini_anahtarlarini_tasi() -> None:
    """Move the plaintext Gemini key older versions left in %APPDATA%\\EduTrace.

    1.1 and earlier wrote it to settings.json and appended a GEMINI_API_KEY line
    to .env on every change. The key moves into gizli.json and both copies go.
    """
    import json

    appdata = os.getenv("APPDATA")
    if not appdata:
        return
    klasor = os.path.join(appdata, "EduTrace")
    ayar_yolu = os.path.join(klasor, "settings.json")
    try:
        with open(ayar_yolu, encoding="utf-8") as f:
            ayarlar = json.load(f)
    except (OSError, ValueError):
        ayarlar = None
    if isinstance(ayarlar, dict) and "gemini_api_key" in ayarlar:
        eski = str(ayarlar.pop("gemini_api_key") or "").strip()
        try:
            if eski and not gizli_ayarlar.al("gemini_api_key"):
                gizli_ayarlar.guncelle({"gemini_api_key": sifrele(eski)})
            with open(ayar_yolu, "w", encoding="utf-8") as f:
                json.dump(ayarlar, f)
            print("[+] Eski duz metin Gemini anahtari sifreli depoya tasindi.")
        except (OSError, GizliHata) as exc:
            print(f"[!] Eski Gemini anahtari tasinamadi: {exc}")
            return

    env_yolu = os.path.join(klasor, ".env")
    try:
        with open(env_yolu, encoding="utf-8") as f:
            satirlar = f.readlines()
    except OSError:
        return
    kalan = [s for s in satirlar if not s.strip().startswith("GEMINI_API_KEY")]
    if len(kalan) != len(satirlar):
        try:
            if any(s.strip() for s in kalan):
                with open(env_yolu, "w", encoding="utf-8") as f:
                    f.writelines(kalan)
            else:
                os.remove(env_yolu)
        except OSError as exc:
            print(f"[!] Eski .env temizlenemedi: {exc}")


def gemini_anahtarini_hazirla() -> None:
    """Use the key saved from the panel; GEMINI_API_KEY in .env is the fallback."""
    eski_gemini_anahtarlarini_tasi()
    try:
        anahtar = coz(gizli_ayarlar.al("gemini_api_key", ""))
    except GizliHata as exc:
        print(f"[!] Kayitli Gemini anahtari cozulemedi: {exc}")
        return
    if anahtar:
        egitici_motor.guncelle_api_key(anahtar)


def motor_sagligi() -> dict[str, Any]:
    """Whether detection is really running, not just whether the engine process is up."""
    gecen = time.time() - SAGLIK["son_dongu"]
    return {
        "calisiyor": gecen < SAGLIK_ZAMAN_ASIMI,
        "hata": SAGLIK["hata"],
        "asiri_yuk": SAGLIK["asiri_yuk"],
        "npcap_yok": SAGLIK["npcap_yok"],
    }


def saglik_yayincisi() -> None:
    """Publish the heartbeat so the panel can tell a stalled detection loop from a healthy one."""
    while True:
        socketio.emit("motor_sagligi", motor_sagligi())
        time.sleep(SAGLIK_YAYIN_ARALIGI)


def ai_durumu() -> dict[str, Any]:
    return {"anahtar_var": egitici_motor.client is not None}
tehdit_listeleri = TehditListeleri(_istihbarat_klasoru())
# Per-attack texts for the report without Gemini; the pack is refreshed with the lists
saldiri_bilgisi = SaldiriBilgisi(_istihbarat_klasoru())
yeni_tehdit_izleyici = YeniTehditIzleyici(_istihbarat_klasoru())


@socketio.on("karar_ver")
@yetkili
def karar_uygula(_data: dict[str, Any]) -> None:
    """Reject manual intervention requests while autonomous mode is active."""
    print("[!] Manuel mudahale reddedildi. Sistem otonom XDR modunda calisiyor.")


# PIDs of the processes the dashboard currently lists; only these may be terminated
_aktif_pidler: set[int] = set()


@socketio.on("surec_sonlandir")
@yetkili
def surec_sonlandir(data: Any) -> None:
    """Terminates process(es) requested by the user from the dashboard.

    The client only names PIDs it saw in ``aktif_uygulamalar``. The protected-name
    check uses the real process name: a client-supplied name proves nothing.
    """
    if not isinstance(data, dict) or not isinstance(data.get("pids"), list):
        return
    ad = str(data.get("ad", "Bilinmeyen Surec"))

    basarili_sayi = 0
    hatalar = []

    for pid in data["pids"]:
        try:
            pid = int(pid)
            with _state_lock:
                listede = pid in _aktif_pidler
            if not listede or pid == os.getpid():
                hatalar.append(f"PID {pid} listede degil")
                continue
            p = psutil.Process(pid)
            if p.name().lower() in KORUNAN_SURECLER:
                socketio.emit(
                    "islem_bildirimi",
                    {"durum": "hata", "mesaj": f"Kritik sistem sureci ({p.name()}) sonlandirilamaz!"},
                )
                return
            p.terminate()
            basarili_sayi += 1
        except (TypeError, ValueError):
            hatalar.append("gecersiz PID")
        except (psutil.NoSuchProcess, psutil.AccessDenied) as exc:
            hatalar.append(str(exc))

    if basarili_sayi > 0:
        socketio.emit(
            "islem_bildirimi",
            {"durum": "basarili", "mesaj": f"{ad} basariyla sonlandirildi ({basarili_sayi} surec)."},
        )
    else:
        socketio.emit(
            "islem_bildirimi",
            {"durum": "hata", "mesaj": f"{ad} sonlandirilamadi: {', '.join(hatalar) if hatalar else 'Yetki yetersiz'}"},
        )


@socketio.on("ip_engelle")
@yetkili
def ip_manuel_engelle(data: Any) -> None:
    """Blocks an IP address on Windows Firewall on user request."""
    ham = data.get("ip", "") if isinstance(data, dict) else ""
    # One canonical spelling, so ::ffff:8.8.8.8 cannot slip past the protected lists
    ip = firewall.kanonik_ip(ham) if isinstance(ham, str) else ""
    if not ip or ip in BEYAZ_LISTE or ip in YEREL_ADRESLER or ip in KORUNAN_DNS:
        socketio.emit("islem_bildirimi", {"durum": "hata", "mesaj": f"{str(ham)[:64]} guvenli listede veya gecersiz!"})
        return

    fw = firewall.ip_engelle(ip)
    # Only a real block hides the IP from detection; a failed or invalid one must not
    if fw.ok:
        with _state_lock:
            ENGELLENEN_IPLER.add(ip)
        engeli_kaydet(ip, "Manuel engelleme")
    socketio.emit(
        "islem_bildirimi",
        {"durum": "basarili" if fw.ok else "hata", "mesaj": fw.message},
    )


def _veri_klasoru() -> str:
    return os.path.join(os.getenv("PROGRAMDATA") or os.path.expanduser("~"), "EduTrace")


olay_gecmisi = OlayGecmisi(os.path.join(_veri_klasoru(), "olaylar.db"))
# Firewall rules outlive the engine, so the list of what EduTrace blocked does too
engel_kayitlari = GizliAyarlar(os.path.join(_veri_klasoru(), "engellenenler.json"))
ENGELLENEN_IPLER.update(engel_kayitlari.hepsi())
# User settings that are not secrets of an add-on: the whitelist and the toast switch
uygulama_ayarlari = GizliAyarlar(os.path.join(_veri_klasoru(), "ayarlar.json"))
beyaz_liste = BeyazListe(uygulama_ayarlari)
bildirimci = BildirimGonderici(uygulama_ayarlari)

# File watcher (off until the user switches it on): checks new files against a local list of
# known-bad SHA-256 hashes. Only hashes are used and nothing leaves the machine; the list
# itself is downloaded while watching is on.
DOSYA_IZLEME_ANAHTARI = "dosya_izleme_acik"
ZARARLI_HASH_DOSYASI = "zararli_sha256.txt"
dosya_hashleri = ZararliHashler()
zararli_indirici = ZararliListeIndirici(_istihbarat_klasoru())
ZARARLI_KONTROL_SN = 3600
_zararli_uyandir = threading.Event()


def zararli_hashleri_yukle() -> None:
    """The user's own list and the downloaded one."""
    dosya_hashleri.yukle([os.path.join(_istihbarat_klasoru(), ZARARLI_HASH_DOSYASI), zararli_indirici.yol()])


def zararli_listesi_tazele() -> None:
    """Refresh the downloaded list, only while the user has file watching on."""
    if dosya_izleyici.calisiyor and zararli_indirici.guncelle():
        zararli_hashleri_yukle()
        socketio.emit("dosya_izleme", dosya_izleme_durumu())


def zararli_listesi_dongusu() -> None:
    while True:
        try:
            zararli_listesi_tazele()
        except Exception as exc:  # noqa: BLE001  a list refresh must never take the engine down
            print(f"[!] Zararli ozet listesi yenilenemedi: {type(exc).__name__}: {exc}")
        _zararli_uyandir.wait(ZARARLI_KONTROL_SN)
        _zararli_uyandir.clear()


def dosya_uyarisi_isle(uyari: Any) -> None:
    socketio.emit("dosya_uyarisi", uyari.sozluk())
    try:
        bildirimci.dosya(uyari.ad, uyari.tespit, CURRENT_LANG)
    except Exception as exc:  # noqa: BLE001  a missing toast must not hide the alert
        print(f"[!] Dosya bildirimi gosterilemedi: {type(exc).__name__}: {exc}")


dosya_izleyici = DosyaIzleyici(
    dosya_hashleri, dosya_uyarisi_isle, haric_yollar=[_veri_klasoru(), _istihbarat_klasoru()],
)


# Files the user chose to move out of the way; the engine never quarantines on its own
karantina_deposu = Karantina(
    os.path.join(_veri_klasoru(), "karantina"),
    GizliAyarlar(os.path.join(_veri_klasoru(), "karantina.json")),
)


# Pro extras for the file watcher: what Defender already found, and which running program is a
# flagged file. Both are read-only; the free engine never runs them (see ProKancalari).
GELISMIS_ARALIK_SN = 30
surec_eslestirici = SurecEslestirici()
defender_tespitleri: deque = deque(maxlen=50)
surec_eslesmeleri: list[Any] = []


def dosya_izleme_destekleniyor() -> bool:
    return sys.platform == "win32" and watchdog_var_mi()


def dosya_izleme_baslat() -> bool:
    """Load the hash list and start watching; False when this machine cannot do it."""
    if not dosya_izleme_destekleniyor():
        return False
    zararli_hashleri_yukle()
    dosya_izleyici.baslat(WatchdogKaynagi())
    _zararli_uyandir.set()  # fetch a missing or old list now rather than in an hour
    return True


def dosya_izleme_durumu() -> dict[str, Any]:
    gelismis = bool(pro.dosya_gelismis())
    return {
        "acik": bool(uygulama_ayarlari.al(DOSYA_IZLEME_ANAHTARI, False)),
        "calisiyor": dosya_izleyici.calisiyor,
        "destekleniyor": dosya_izleme_destekleniyor(),
        "taranan": dosya_izleyici.taranan,
        "hash_sayisi": len(dosya_hashleri),
        "uyarilar": [u.sozluk() for u in list(dosya_izleyici.uyarilar)],
        "karantina": karantina_deposu.listele(),
        "gelismis": gelismis,
        "defender": [t.sozluk() for t in list(defender_tespitleri)] if gelismis else [],
        "surecler": [e.sozluk() for e in list(surec_eslesmeleri)] if gelismis else [],
    }


def dosya_gelismis_tur() -> bool:
    """One Pro pass: new Defender detections and processes matching flagged files; True if anything changed."""
    global surec_eslesmeleri
    if not (pro.dosya_gelismis() and dosya_izleyici.calisiyor):
        return False
    degisti = False
    gorulen = {t.kayit_no for t in defender_tespitleri}
    for t in reversed(defender_son_tespitler()):
        if t.kayit_no not in gorulen:
            defender_tespitleri.append(t)
            degisti = True
    uyarilar = list(dosya_izleyici.uyarilar)
    yollar = [u.yol for u in uyarilar] + [t.yol for t in defender_tespitleri if t.yol]
    yeni = surec_eslestirici.tara(yollar, [u.sha256 for u in uyarilar])
    if {(e.pid, e.yol, e.uzak_adresler) for e in yeni} != {(e.pid, e.yol, e.uzak_adresler) for e in surec_eslesmeleri}:
        degisti = True
    surec_eslesmeleri = yeni
    if degisti:
        socketio.emit("dosya_izleme", dosya_izleme_durumu())
    return degisti


def dosya_gelismis_dongusu() -> None:
    while True:
        try:
            dosya_gelismis_tur()
        except Exception as exc:  # noqa: BLE001  an extra must never take the engine down
            print(f"[!] Gelismis dosya kontrolu basarisiz: {type(exc).__name__}: {exc}")
        time.sleep(GELISMIS_ARALIK_SN)


@socketio.on("dosya_izleme_iste")
@yetkili
def dosya_izleme_iste(_data: Any = None) -> None:
    socketio.emit("dosya_izleme", dosya_izleme_durumu(), to=request.sid)


@socketio.on("dosya_izleme_kaydet")
@yetkili
def dosya_izleme_kaydet(data: Any) -> None:
    acik = data.get("acik") if isinstance(data, dict) else None
    if not isinstance(acik, bool):
        return
    if acik and not dosya_izleyici.calisiyor and not dosya_izleme_baslat():
        socketio.emit("islem_bildirimi", {"durum": "hata", "mesaj": "Dosya izleme bu bilgisayarda desteklenmiyor."})
        socketio.emit("dosya_izleme", dosya_izleme_durumu())
        return
    if not acik:
        dosya_izleyici.durdur()
    try:
        uygulama_ayarlari.guncelle({DOSYA_IZLEME_ANAHTARI: acik})
    except OSError as exc:
        socketio.emit("islem_bildirimi", {"durum": "hata", "mesaj": f"Ayar kaydedilemedi: {exc}"})
    socketio.emit("dosya_izleme", dosya_izleme_durumu())


@socketio.on("dosya_karantina_al")
@yetkili
def dosya_karantina_al(data: Any) -> None:
    """Move a flagged file to quarantine, but only one the watcher actually reported."""
    if not isinstance(data, dict):
        return
    sha, yol = str(data.get("sha256", "")).lower(), str(data.get("yol", ""))
    uyari = next((u for u in list(dosya_izleyici.uyarilar) if u.sha256 == sha and u.yol == yol), None)
    if uyari is None:
        socketio.emit("islem_bildirimi", {"durum": "hata", "mesaj": "Bu dosya için açık bir uyarı yok."})
        return

    def calistir() -> None:
        try:
            karantina_deposu.al(uyari.yol, uyari.sha256, uyari.tespit)
            socketio.emit("islem_bildirimi", {"durum": "basarili", "mesaj": f"{uyari.ad} karantinaya alındı."})
        except KarantinaHatasi as exc:
            socketio.emit("islem_bildirimi", {"durum": "hata", "mesaj": str(exc)})
        socketio.emit("dosya_izleme", dosya_izleme_durumu())

    _background_executor.submit(calistir)


@socketio.on("dosya_karantina_geri_al")
@yetkili
def dosya_karantina_geri_al(data: Any) -> None:
    kimlik = str(data.get("kimlik", "")) if isinstance(data, dict) else ""

    def calistir() -> None:
        try:
            yol = karantina_deposu.geri_al(kimlik)
            socketio.emit("islem_bildirimi", {"durum": "basarili", "mesaj": f"{os.path.basename(yol)} geri alındı."})
        except KarantinaHatasi as exc:
            socketio.emit("islem_bildirimi", {"durum": "hata", "mesaj": str(exc)})
        socketio.emit("dosya_izleme", dosya_izleme_durumu())

    _background_executor.submit(calistir)


def engeli_kaydet(ip: str, neden: str) -> None:
    try:
        engel_kayitlari.guncelle({ip: {"zaman": time.time(), "neden": neden}})
    except OSError as exc:
        print(f"[!] Engel kaydi yazilamadi: {exc}")


def engellenenleri_gonder() -> None:
    kayitlar = [
        {"ip": ip, **bilgi}
        for ip, bilgi in engel_kayitlari.hepsi().items()
        if isinstance(bilgi, dict)
    ]
    kayitli = {k["ip"] for k in kayitlar}
    # Rules an older version created kept no record; show them so they can be undone
    for ip in firewall.engel_kurallari():
        if ip not in kayitli:
            kayitlar.append({"ip": ip, "zaman": 0, "neden": "", "kayitsiz": True})
    kayitlar.sort(key=lambda k: k.get("zaman", 0), reverse=True)
    socketio.emit("engellenenler", kayitlar)


@socketio.on("engellenenler_iste")
@yetkili
def engellenenler_iste(_data: Any = None) -> None:
    engellenenleri_gonder()


@socketio.on("engeli_kaldir")
@yetkili
def engeli_kaldir(data: Any) -> None:
    """Undo a block. Free: every user must be able to reverse a block."""
    ip = str(data.get("ip", "")) if isinstance(data, dict) else ""
    # A rule from an older version has no record; the firewall itself is the proof
    if not ip or (engel_kayitlari.al(ip) is None and ip not in firewall.engel_kurallari()):
        socketio.emit("islem_bildirimi", {"durum": "hata", "mesaj": f"{ip} EduTrace tarafindan engellenmemis."})
        return
    fw = firewall.ip_engeli_kaldir(ip)
    if fw.ok:
        try:
            engel_kayitlari.guncelle({ip: None})
        except OSError as exc:
            print(f"[!] Engel kaydi silinemedi: {exc}")
        with _state_lock:
            ENGELLENEN_IPLER.discard(ip)
        _last_threat_time.pop(ip, None)
    socketio.emit("islem_bildirimi", {"durum": "basarili" if fw.ok else "hata", "mesaj": fw.message})
    engellenenleri_gonder()


@socketio.on("beyaz_liste_iste")
@yetkili
def beyaz_liste_iste(_data: Any = None) -> None:
    socketio.emit("beyaz_liste", beyaz_liste.listele(), to=request.sid)


@socketio.on("beyaz_liste_ekle")
@yetkili
def beyaz_liste_ekle(data: Any) -> None:
    """Add an IP or CIDR whose alerts are ignored from now on."""
    data = data if isinstance(data, dict) else {}
    try:
        kayit = beyaz_liste.ekle(str(data.get("ip", "")), str(data.get("not", "")))
    except BeyazListeHatasi as exc:
        socketio.emit("islem_bildirimi", {"durum": "hata", "mesaj": str(exc)})
        return
    except OSError as exc:
        socketio.emit("islem_bildirimi", {"durum": "hata", "mesaj": f"Beyaz liste kaydedilemedi: {exc}"})
        return
    socketio.emit(
        "islem_bildirimi",
        {"durum": "basarili", "mesaj": f"{kayit['girdi']} beyaz listeye eklendi; bu adresten alarm gelmeyecek."},
    )
    socketio.emit("beyaz_liste", beyaz_liste.listele())


@socketio.on("beyaz_liste_cikar")
@yetkili
def beyaz_liste_cikar(data: Any) -> None:
    girdi = str(data.get("ip", "")) if isinstance(data, dict) else ""
    try:
        cikti = beyaz_liste.cikar(girdi)
    except OSError as exc:
        socketio.emit("islem_bildirimi", {"durum": "hata", "mesaj": f"Beyaz liste kaydedilemedi: {exc}"})
        return
    if cikti:
        socketio.emit("islem_bildirimi", {"durum": "basarili", "mesaj": f"{girdi[:64]} beyaz listeden cikarildi."})
    else:
        socketio.emit("islem_bildirimi", {"durum": "hata", "mesaj": f"{girdi[:64]} beyaz listede yok."})
    socketio.emit("beyaz_liste", beyaz_liste.listele())


def bildirim_ayari_gonder(hedef: str | None = None) -> None:
    yuk = {"acik": bildirimci.acik, "destekleniyor": sys.platform == "win32"}
    if hedef:
        socketio.emit("bildirim_ayari", yuk, to=hedef)
    else:
        socketio.emit("bildirim_ayari", yuk)


@socketio.on("bildirim_ayari_iste")
@yetkili
def bildirim_ayari_iste(_data: Any = None) -> None:
    bildirim_ayari_gonder(request.sid)


@socketio.on("bildirim_ayari_kaydet")
@yetkili
def bildirim_ayari_kaydet(data: Any) -> None:
    acik = data.get("acik") if isinstance(data, dict) else None
    if not isinstance(acik, bool):
        return
    try:
        bildirimci.ayarla(acik)
    except OSError as exc:
        socketio.emit("islem_bildirimi", {"durum": "hata", "mesaj": f"Ayar kaydedilemedi: {exc}"})
    bildirim_ayari_gonder()


@socketio.on("bildirim_dene")
@yetkili
def bildirim_dene(_data: Any = None) -> None:
    """Show a test toast so the user can see the notifications work."""
    sid = request.sid

    def calistir() -> None:
        gosterildi = bildirimci.deneme(CURRENT_LANG)
        socketio.emit("bildirim_denendi", {"gosterildi": gosterildi}, to=sid)

    _background_executor.submit(calistir)


@socketio.on("haftalik_ozet_iste")
@yetkili
def haftalik_ozet_iste(_data: Any = None) -> None:
    """Summary of the last 7 days. Counts only, so it is free; the alert list stays limited."""
    olaylar = olay_gecmisi.listele(14, limit=50000)
    ozet = ozet_olustur(olaylar)
    ozet["metin"] = ozet_metni(ozet, CURRENT_LANG)
    socketio.emit("haftalik_ozet", ozet, to=request.sid)


def gecmis_gunu(data: Any) -> int:
    """Requested history window, capped by the edition (1 day free)."""
    try:
        gun = int(data.get("gun", 1)) if isinstance(data, dict) else 1
    except (TypeError, ValueError):
        gun = 1
    return max(1, min(gun, pro.gecmis_gun_siniri()))


@socketio.on("gecmis_iste")
@yetkili
def gecmis_iste(data: Any = None) -> None:
    gun = gecmis_gunu(data)
    olaylar = olay_gecmisi.listele(gun, limit=500)
    socketio.emit(
        "gecmis",
        {
            "gun": gun,
            "pro": pro.aktif,
            "olaylar": olaylar,
            "olay_gruplari": olaylari_grupla(olaylar),
        },
        to=request.sid,
    )


@socketio.on("olay_ozeti_iste")
@yetkili
def olay_ozeti_iste(data: Any = None) -> None:
    """Summarise one incident from the history; the answer arrives as ``olay_ozeti``."""
    olay_id = str(data.get("id", "")) if isinstance(data, dict) else ""
    sid = request.sid
    gun = gecmis_gunu({"gun": SAKLAMA_GUN})
    olay = next(
        (o for o in olaylari_grupla(olay_gecmisi.listele(gun, limit=500)) if o["id"] == olay_id),
        None,
    )
    if olay is None:
        socketio.emit("olay_ozeti", {"id": olay_id, "ozet": None}, to=sid)
        return

    def calistir() -> None:
        ozet = egitici_motor.olay_ozeti_uret(olay)
        socketio.emit("olay_ozeti", {"id": olay_id, "ozet": ozet}, to=sid)

    # Not the shared pool: calistir waits on a pool job of its own (the Gemini call)
    socketio.start_background_task(calistir)


@socketio.on("lisans_durumu")
@yetkili
def lisans_durumu_al(data: Any) -> None:
    """The panel forwards the license key; only the Pro add-on can verify it.

    An ``is_pro`` flag from the panel is ignored: the engine never takes the
    client's word for it.
    """
    data = data if isinstance(data, dict) else {}
    pro.lisans_al(str(data.get("license_key") or ""), str(data.get("instance_id") or ""))


@socketio.on("dil_degistir")
@yetkili
def dil_degistir_al(data: dict[str, Any]) -> None:
    """Updates the active language ('tr' or 'en') for AI generation and system messages."""
    global CURRENT_LANG
    yeni_dil = str(data.get("dil", "tr")).lower()
    if yeni_dil in ("tr", "en"):
        CURRENT_LANG = yeni_dil
        print(f"[+] Dil secimi guncellendi: {CURRENT_LANG.upper()}")


@socketio.on("simulasyon_baslat")
@yetkili
def simulasyon_baslat(data: dict[str, Any] | None = None) -> None:
    """Triggers a safe, realistic educational threat simulation showcasing XDR defense."""
    print("[*] Egitici Tehdit Simulasyonu Baslatiliyor...")

    sim_ip = "203.0.113.42"  # RFC 5737 TEST-NET-3 (Safe test IP)

    if CURRENT_LANG == "en":
        saldiri_turu = "Nmap Stealth Scan (SYN/FIN Probe)"
        aciklama = f"Security Simulation: Detected covert port probe from {sim_ip} attempting to map open services."
        islem_durumu = f"Simulated threat detected ({sim_ip}). Threat: {saldiri_turu}. Nothing was blocked."
        if pro.aktif:
            islem_durumu = f"[PRO SHIELD] {islem_durumu}"
    else:
        saldiri_turu = "Gizli Ağ Taraması (Nmap Stealth Scan)"
        aciklama = f"Güvenlik Simülasyonu: {sim_ip} adresinden açık portları tespit etmeye çalışan gizli TCP bayrak kombinasyonları yakalandı."
        islem_durumu = f"Simülasyon saldırısı tespit edildi ({sim_ip}). Tehdit: {saldiri_turu}. Gerçek bir engel uygulanmadı."
        if pro.aktif:
            islem_durumu = f"[PRO KALKAN] {islem_durumu}"

    def _calistir() -> None:
        try:
            # Emit incoming suspicious traffic for visual feedback on radar/traffic table
            socketio.emit("temiz_trafik", {"ip": sim_ip, "paket": 1420})
            time.sleep(0.6)  # Realistic simulation delay
            egitici_rapor = egitici_motor.tavsiye_uret(
                "nmap_recon.exe", sim_ip, "Simulasyon (Spamhaus DROP eslesmesi)", saldiri_turu=saldiri_turu
            )
            socketio.emit(
                "islem_sonucu",
                {
                    "mesaj": islem_durumu,
                    "durum": "basarili",
                    "saldiri_turu": saldiri_turu,
                    "aciklama": aciklama,
                    "egitici_rapor": egitici_rapor,
                },
            )
            print(f"[+] Simulasyon basariyla tamamlandi: {saldiri_turu}")
        except Exception as exc:
            print(f"[!] Simulasyon sirasinda hata olustu: {exc}")
            import traceback
            traceback.print_exc()
            fallback_rapor = egitici_motor._varsayilan_rapor(sim_ip, saldiri_turu)
            socketio.emit(
                "islem_sonucu",
                {
                    "mesaj": islem_durumu,
                    "durum": "basarili",
                    "saldiri_turu": saldiri_turu,
                    "aciklama": aciklama,
                    "egitici_rapor": fallback_rapor,
                },
            )
        # Real alerts are stored; the simulation is too, so the history window shows it
        # (the description already says it is a simulation).
        try:
            olay_gecmisi.kaydet(sim_ip, saldiri_turu, "Simulasyon", aciklama, islem_durumu, False)
        except Exception as exc:
            print(f"[!] Simulasyon gecmise yazilamadi: {exc}")
        # Already on the simulation's own thread, so the toast may block here
        try:
            bildirimci.saldiri(sim_ip, saldiri_turu, False, CURRENT_LANG)
        except Exception as exc:
            print(f"[!] Simulasyon bildirimi gosterilemedi: {exc}")
        # Let users check their alert channels end to end; marked so nobody
        # mistakes it for a real attack. Pro's per-IP limit still applies.
        try:
            pro.alarm_sonrasi(sim_ip, f"[Simulasyon] {saldiri_turu}", islem_durumu, aciklama)
        except Exception as exc:
            print(f"[!] Simulasyon bildirimi gonderilemedi: {exc}")

    threading.Thread(target=_calistir, daemon=True).start()


@socketio.on("gemini_key_guncelle")
@yetkili
def gemini_key_guncelle_al(data: dict[str, Any]) -> None:
    """Update the Gemini key in memory and store it DPAPI-encrypted; "" removes it."""
    yeni_key = str(data.get("api_key", "") if isinstance(data, dict) else "").strip()
    try:
        gizli_ayarlar.guncelle({"gemini_api_key": sifrele(yeni_key) or None})
    except (OSError, GizliHata) as exc:
        print(f"[!] API anahtari kaydedilemedi: {exc}")
        socketio.emit("islem_bildirimi", {"durum": "hata", "mesaj": f"API anahtari kaydedilemedi: {exc}"})
        return
    basarili = egitici_motor.guncelle_api_key(yeni_key)
    socketio.emit("ai_durumu", ai_durumu())

    if basarili:
        msg = "Google Gemini API anahtarı başarıyla bağlandı!" if CURRENT_LANG == "tr" else "Google Gemini API key connected successfully!"
        socketio.emit("islem_bildirimi", {"durum": "basarili", "mesaj": msg})
    else:
        msg = "API anahtarı temizlendi, dahili şablon devrede." if CURRENT_LANG == "tr" else "API key cleared, built-in template active."
        socketio.emit("islem_bildirimi", {"durum": "bilgi", "mesaj": msg})


def _baglantilar() -> list:
    """Return inet connections; empty list if access is denied (run as admin)."""
    try:
        return psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError) as exc:
        print(f"[!] Baglanti listesi okunamadi (yonetici olarak calistirin): {exc}")
        return []


def surec_bilgisi_al(hedef_ip: str) -> tuple[str, int | None]:
    """Map a remote IP to its owning process name and PID."""
    for conn in _baglantilar():
        if conn.raddr and conn.raddr.ip == hedef_ip and conn.pid:
          try:
            process = psutil.Process(conn.pid)
            return process.name(), conn.pid
          except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return "Bilinmeyen Kaynak", None


def ip_adresleri(pkt: Any) -> tuple[str, str] | None:
    """Source and destination of an IPv4 or IPv6 packet, or ``None`` for anything else."""
    if IP in pkt:
        return pkt[IP].src, pkt[IP].dst
    if IPv6 in pkt:
        return pkt[IPv6].src, pkt[IPv6].dst
    return None


def ag_ronto_cek(sure: int) -> dict[str, dict[str, Any]]:
    """Capture IPv4/IPv6 TCP, UDP and ICMP packets for ``sure`` seconds and aggregate per source IP.

    Packets are counted as they arrive and not kept, so memory stays flat even under a flood.
    Past ``MAKS_PENCERE_PAKET`` only the per-source packet count is still kept (the flood's
    source must stay visible); past ``MAKS_PENCERE_IP`` new sources are ignored for the window.
    """
    stats: dict[str, dict[str, Any]] = defaultdict(lambda: {"p": 0, "pt": set(), "udp_p": 0, "icmp_p": 0})
    sayac = [0]
    SAGLIK["asiri_yuk"] = False

    def isle(pkt: Any) -> None:
        sayac[0] += 1
        asiri = sayac[0] > MAKS_PENCERE_PAKET
        if asiri:
            SAGLIK["asiri_yuk"] = True
        adresler = ip_adresleri(pkt)
        if adresler is None:
            return
        src_ip, dst_ip = adresler
        if src_ip not in stats and len(stats) >= MAKS_PENCERE_IP:
            SAGLIK["asiri_yuk"] = True
            return
        stats[src_ip]["p"] += 1
        if asiri:
            return
        bizden = src_ip in YEREL_ADRESLER

        if TCP in pkt:
            sport, dport = pkt[TCP].sport, pkt[TCP].dport
            flags = int(pkt[TCP].flags)
            if bizden:
                imza_motoru.giden_tcp_kaydet(dst_ip, dport)
            # A server's reply lands on our ephemeral port, which is not a scan target
            if not imza_motoru.tcp_yanit_mi(src_ip, sport, flags):
                stats[src_ip]["pt"].add(dport)
            imza_motoru.kayit_ekle(src_ip, dport, "TCP", flags, sport=sport)
        elif UDP in pkt:
            sport, dport = pkt[UDP].sport, pkt[UDP].dport
            if bizden:
                imza_motoru.giden_udp_kaydet(dst_ip, dport)
            # On a reply to our own request, dport is just our ephemeral port, not a target
            if not imza_motoru.udp_yanit_mi(src_ip, sport):
                stats[src_ip]["pt"].add(dport)
            stats[src_ip]["udp_p"] += 1
            imza_motoru.kayit_ekle(src_ip, dport, "UDP", 0, sport=sport)
        # ICMPv6 also carries neighbour discovery and router adverts; only echo requests are pings
        elif ICMP in pkt or ICMPv6EchoRequest in pkt:
            stats[src_ip]["icmp_p"] += 1
            imza_motoru.kayit_ekle(src_ip, 0, "ICMP", 0)

    sniff(filter="ip or ip6", timeout=sure, prn=isle, store=False)
    return stats


def eski_kayitlari_temizle() -> None:
    """Forget per-IP state older than its window; forged sources would grow it without bound."""
    now = time.time()
    imza_motoru.eskileri_temizle()
    with _state_lock:
        for tablo, omur in ((_last_traffic_emit, 60.0), (_last_threat_time, 3 * THREAT_COOLDOWN)):
            for ip in [k for k, t in tablo.items() if now - t > omur]:
                del tablo[ip]


def emit_temiz_trafik(ip: str, paket: int) -> None:
    """Emit clean-traffic events with per-IP throttling."""
    now = time.time()
    if now - _last_traffic_emit.get(ip, 0) < TRAFFIC_EMIT_COOLDOWN:
        return
    _last_traffic_emit[ip] = now
    socketio.emit("temiz_trafik", {"ip": ip, "paket": paket})


# Where an alert came from decides how much evidence it carries
KAYNAK_IMZA = "imza"  # signature rule matched concrete attack behaviour
KAYNAK_ESIK = "esik"  # hard volume threshold (1000+ packets to 50+ ports)
KAYNAK_ML = "ml"      # IsolationForest: traffic is unusual, not proven malicious


def korunan_ip_mi(ip: str) -> bool:
    """IPs that must never be blocked automatically.

    Packet sources can be forged, so an attacker on the same network could make
    EduTrace block a resolver or a server we are talking to. A well-known DNS
    server, or any host we hold an established connection with, is skipped.
    """
    ip = firewall.kanonik_ip(ip) or ip
    if ip in KORUNAN_DNS:
        return True
    return any(
        c.status == "ESTABLISHED" and c.raddr and c.raddr.ip == ip for c in _baglantilar()
    )


def engelleme_karari(kaynak: str, istihbarat: dict[str, Any]) -> bool:
    """Whether an alert is acted on (firewall, process kill) or only reported.

    Rule and threshold alerts are based on observed attack behaviour. An ML
    anomaly only says the traffic is unusual, so the IP has to be on a threat
    intelligence blocklist before anything is blocked.
    """
    if kaynak in (KAYNAK_IMZA, KAYNAK_ESIK):
        return True
    skor = istihbarat.get("istihbarat_skoru")
    return isinstance(skor, int) and not isinstance(skor, bool) and skor > 0


def _raporu_gonder(
    ip: str,
    exe_adi: str,
    istihbarat: str,
    saldiri_turu: str,
    aciklama: str,
    islem_durumu: str,
    engellendi: bool,
) -> None:
    """Write the educational report and send the alarm to the panel with it."""
    print("[*] Egitici Asistan (Gemini) rapor hazirliyor...")
    try:
        rapor = egitici_motor.tavsiye_uret(
            exe_adi, ip, istihbarat, saldiri_turu=saldiri_turu, engellendi=engellendi
        )
    except Exception as exc:  # the alarm itself must still reach the panel
        print(f"[!] Rapor hazirlanamadi: {type(exc).__name__}: {exc}")
        rapor = egitici_motor._varsayilan_rapor(ip, saldiri_turu)
    socketio.emit(
        "islem_sonucu",
        {
            "mesaj": islem_durumu,
            "durum": "basarili",
            "saldiri_turu": saldiri_turu,
            "aciklama": aciklama,
            "egitici_rapor": rapor,
        },
    )


def _tehdit_isle(
    ip: str,
    exe_adi: str,
    pid: int | None,
    saldiri_turu: str = "Supheli Ag Taramasi",
    aciklama: str = "",
    kaynak: str = KAYNAK_ML,
) -> None:
    """Run threat intelligence, blocking, and educational reporting in background."""
    try:
        if beyaz_liste.icerir(ip) or pro.beyaz_listede(ip):
            print(f"[~] {ip} kullanicinin beyaz listesinde; alarm yok sayildi.")
            return
        print(f"\n[!!!] TEHDIT YAKALANDI: {ip} -> {saldiri_turu} (kaynak: {kaynak})")
        istihbarat_raporu = istihbarat_sorgula(ip)

        if korunan_ip_mi(ip):
            print(f"[~] {ip} korunan/etkin bagli adres; sahte kaynak olabilir, engellenmedi.")
            olay_gecmisi.kaydet(ip, saldiri_turu, kaynak, aciklama, "Izleniyor (korunan adres, engellenmedi)", False)
            socketio.emit(
                "islem_bildirimi",
                {
                    "durum": "bilgi",
                    "mesaj": f"{ip} adresinden {saldiri_turu} goruldu; ancak bu adres bilinen bir DNS "
                    "sunucusu ya da etkin bagli oldugunuz bir host. Kaynak sahte olabilir, engellenmedi.",
                },
            )
            return

        if not engelleme_karari(kaynak, istihbarat_raporu):
            print(
                f"[~] {ip}: ML anomalisi tehdit listelerinde dogrulanmadi; "
                "engellenmedi, izlenmeye devam ediliyor."
            )
            olay_gecmisi.kaydet(ip, saldiri_turu, kaynak, aciklama, "Izleniyor (engellenmedi)", False)
            socketio.emit(
                "islem_bildirimi",
                {
                    "durum": "bilgi",
                    "mesaj": f"{ip} adresinde olagan disi trafik goruldu ({saldiri_turu}); "
                    "bilinen tehdit listelerinde olmadigi icin engellenmedi, izleniyor.",
                },
            )
            return

        print(f"[X] OTONOM MUDAHALE: {ip} ({saldiri_turu}) engelleniyor...")
        if pid and exe_adi.lower() in KORUNAN_SURECLER:
            islem_durumu = f"Korunan sistem sureci ({exe_adi}) sonlandirilmadi; {ip} izleme listesine alindi."
        elif pid and pro.oto_sonlandir():
            try:
                psutil.Process(int(pid)).terminate()
                islem_durumu = f"Zararli surec ({exe_adi}) otonom olarak sonlandirildi."
            except (psutil.NoSuchProcess, psutil.AccessDenied) as exc:
                islem_durumu = f"Surece mudahale edilemedi: {exc}"
        elif pid:
            islem_durumu = (
                f"Supheli surec ({exe_adi}, PID {pid}) tespit edildi. "
                f"Saldiri Turu: {saldiri_turu}."
            )
        else:
            islem_durumu = f"Dis kaynakli saldiri tespit edildi ({ip}). Tehdit: {saldiri_turu}."

        guvenlik_duvari_engelledi = False
        if pro.oto_firewall():
            fw = firewall.ip_engelle(ip)
            print(f"[*] Guvenlik duvari: {fw.message}")
            islem_durumu += f" {fw.message}"
            if fw.ok:
                guvenlik_duvari_engelledi = True
                # Only a real block hides the IP from detection; otherwise keep watching it
                with _state_lock:
                    ENGELLENEN_IPLER.add(ip)
                engeli_kaydet(ip, saldiri_turu)

        olay_gecmisi.kaydet(ip, saldiri_turu, kaynak, aciklama, islem_durumu, guvenlik_duvari_engelledi)
        _background_executor.submit(pro.alarm_sonrasi, ip, saldiri_turu, islem_durumu, aciklama)
        # "Blocked" only when the firewall rule really went in; otherwise the user still has to act
        _background_executor.submit(
            bildirimci.saldiri, ip, saldiri_turu, guvenlik_duvari_engelledi, CURRENT_LANG
        )
        _rapor_executor.submit(
            _raporu_gonder, ip, exe_adi, istihbarat_ozeti(istihbarat_raporu), saldiri_turu,
            aciklama, islem_durumu, guvenlik_duvari_engelledi,
        )
    except Exception as exc:
        print(f"[!] Tehdit isleme hatasi ({ip}): {type(exc).__name__}: {exc}")
    finally:
        with _state_lock:
            _isleniyor.discard(ip)


def canli_gorev_yoneticisi() -> None:
    """Periodically publish active network processes to connected clients."""
    while True:
        aktif_uygulamalar: list[dict[str, Any]] = []
        gordugum_pidler: set[int] = set()
        for conn in _baglantilar():
          if conn.status != "ESTABLISHED" or not conn.pid or conn.pid in gordugum_pidler:
            continue
          try:
            process = psutil.Process(conn.pid)
            aktif_uygulamalar.append(
              {
                "ad": process.name(),
                "pid": process.pid,
                "ip": conn.raddr.ip if conn.raddr else "Bilinmiyor",
              }
            )
            gordugum_pidler.add(conn.pid)
          except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

        with _state_lock:
            _aktif_pidler.clear()
            _aktif_pidler.update(gordugum_pidler)
        socketio.emit("aktif_uygulamalar", aktif_uygulamalar)
        time.sleep(PROCESS_SCAN_INTERVAL)


def _atlanir_mi(ip: str) -> bool:
    """Sources the user trusts or that are already handled need no analysis."""
    with _state_lock:
        return ip in BEYAZ_LISTE or ip in YEREL_ADRESLER or ip in ENGELLENEN_IPLER or ip in _isleniyor


def _egitime_uygun_mu(ip: str, port_sayisi: int) -> bool:
    """Whether this window may be learned as normal traffic.

    Anything broad enough to trigger the ML alarm, and any source that has alerted
    recently, stays out of the training pool: otherwise a slow scanner would teach the
    model that scanning is normal.
    """
    if port_sayisi > EGITIM_MAX_PORT_SAYISI:
        return False
    with _state_lock:
        return ip not in _last_threat_time


def _ml_tahminleri(anlik: dict[str, dict[str, Any]]) -> dict[str, int]:
    """One model call for every source in the window (a DataFrame per source was slow on busy networks)."""
    adaylar = [(ip, veri) for ip, veri in anlik.items() if not _atlanir_mi(ip)]
    if not adaylar:
        return {}
    tablo = pd.DataFrame([{"p": veri["p"], "pt": len(veri["pt"])} for _, veri in adaylar])
    sonuc = yapay_zeka.predict(tablo)
    return {ip: int(tahmin) for (ip, _), tahmin in zip(adaylar, sonuc)}


def _yeni_tehdit_bildir(ip: str, portlar: set[int]) -> None:
    """Heads-up when the internet reaches a port that newly published vulnerabilities use.

    Information only: it cannot know whether the product is installed, so nothing is blocked.
    """
    try:
        if not ipaddress.ip_address(ip).is_global:
            return
    except ValueError:
        return
    for port, adet, ornekler in yeni_tehdit_izleyici.kontrol(portlar):
        liste = ", ".join(ornekler)
        if CURRENT_LANG == "en":
            mesaj = (
                f"{ip} reached port {port}. {adet} recently published vulnerabilities use this port, "
                f"e.g. {liste}. No action is needed if you do not run these products."
            )
        else:
            mesaj = (
                f"{ip} adresi {port} portuna ulaştı. Bu portu kullanan {adet} yeni güvenlik açığı kaydı var, "
                f"örn: {liste}. Bu ürünleri kullanmıyorsanız bir şey yapmanız gerekmez."
            )
        olay_gecmisi.kaydet(ip, f"BILGI: port {port}", BILGI, mesaj, "Bilgi (engellenmedi)", False)
        socketio.emit("islem_bildirimi", {"durum": "bilgi", "mesaj": mesaj})


def _ip_isle(ip: str, veri: dict[str, Any], su_an: float, anomali: int) -> None:
    """Decide what to do with one source in this window."""
    if _atlanir_mi(ip):
        return

    port_sayisi = len(veri["pt"])

    # 1. Kural Tabanlı Tehdit İmzası Kontrolü (SYN Flood, UDP Flood, ICMP, Brute Force, Stealth Scan)
    imza_alarmi: ThreatAlert | None = imza_motoru.analiz_et(ip, veri)

    kesin_tarama = veri["p"] > 1000 and port_sayisi > 50
    ml_anomali = anomali == -1 and port_sayisi > 20

    if imza_alarmi is not None:
        imza_motoru.sifirla(ip)
        if su_an - _last_threat_time.get(ip, 0) < THREAT_COOLDOWN:
            return
        _last_threat_time[ip] = su_an
        with _state_lock:
            _isleniyor.add(ip)
        exe_adi, pid = surec_bilgisi_al(ip)
        _background_executor.submit(
            _tehdit_isle, ip, exe_adi, pid, imza_alarmi.attack_type, imza_alarmi.description,
            KAYNAK_IMZA,
        )
    elif kesin_tarama or ml_anomali:
        if su_an - _last_threat_time.get(ip, 0) < THREAT_COOLDOWN:
            return
        _last_threat_time[ip] = su_an
        with _state_lock:
            _isleniyor.add(ip)
        saldiri_adi = "Agresif Port Taramasi (DDoS/Kesif)" if kesin_tarama else "Yapay Zeka Anomali Tespiti"
        aciklama = f"{ip} adresinden {port_sayisi} farkli porta {veri['p']} adet supheli paket gonderildi."
        exe_adi, pid = surec_bilgisi_al(ip)
        kaynak = KAYNAK_ESIK if kesin_tarama else KAYNAK_ML
        _background_executor.submit(_tehdit_isle, ip, exe_adi, pid, saldiri_adi, aciklama, kaynak)
    else:
        if _egitime_uygun_mu(ip, port_sayisi):
            dinamik_egitim_havuzu.append({"p": veri["p"], "pt": port_sayisi})
        emit_temiz_trafik(ip, veri["p"])
        _yeni_tehdit_bildir(ip, veri["pt"])


def _pencereyi_isle(
    anlik: dict[str, dict[str, Any]], su_an: float, model_hazir: bool, son_egitim: float, son_temizlik: float
) -> tuple[bool, float, float]:
    """Analyse one capture window; returns the updated (model_hazir, son_egitim, son_temizlik)."""
    if su_an - son_temizlik > 60:
        eski_kayitlari_temizle()
        son_temizlik = su_an

    tahminler = _ml_tahminleri(anlik) if model_hazir else {}
    for ip, veri in anlik.items():
        try:
            _ip_isle(ip, veri, su_an, tahminler.get(ip, 1))
        except Exception as exc:  # one odd source must not hide the others in this window
            print(f"[!] {ip} analiz hatasi: {type(exc).__name__}: {exc}")

    if su_an - son_egitim > ML_RETRAIN_INTERVAL and len(dinamik_egitim_havuzu) >= MIN_TRAINING_SAMPLES:
        yapay_zeka.fit(pd.DataFrame(list(dinamik_egitim_havuzu)))
        model_hazir = True
        son_egitim = su_an
    return model_hazir, son_egitim, son_temizlik


def edutrace_sentinel_motoru() -> None:
    """Main XDR loop: sniff traffic, detect anomalies, and enqueue threat handling.

    A failure while analysing a window is logged and shown through the heartbeat instead
    of silently ending the thread, which used to leave the panel saying "protected".
    """
    global _last_npcap_warn, YEREL_ADRESLER
    print(f"[*] FAZ 1: Baz trafik ogreniliyor (en az {MIN_TRAINING_SAMPLES} ornek)...")
    model_hazir = False
    son_egitim = time.time()
    son_adres_yenileme = time.time()
    son_temizlik = time.time()
    while True:
        su_an = time.time()
        # Temporary IPv6 addresses rotate; keep our own traffic recognisable
        if su_an - son_adres_yenileme > YEREL_ADRES_YENILEME:
            try:
                YEREL_ADRESLER = yerel_adresleri_bul()
            except Exception as exc:
                print(f"[!] Yerel adresler yenilenemedi: {type(exc).__name__}: {exc}")
            son_adres_yenileme = su_an
        try:
            anlik = ag_ronto_cek(SNIFF_TIMEOUT)
        except Exception as exc:  # Npcap eksik / yetki yok vb.
            print(f"[!] Paket yakalama hatasi: {exc}. 5 sn sonra tekrar denenecek.")
            msg_str = str(exc).lower()
            SAGLIK["hata"] = f"Paket yakalama: {type(exc).__name__}"
            if "winpcap" in msg_str or "npcap" in msg_str:
                SAGLIK["npcap_yok"] = True
                if su_an - _last_npcap_warn > 60.0:
                    _last_npcap_warn = su_an
                    socketio.emit(
                        "islem_bildirimi",
                        {
                            "durum": "hata",
                            "mesaj": "Npcap surucusu bulunamadi! Paket yakalamak icin npcap.com adresinden Npcap kurmalisiniz.",
                        },
                    )
            time.sleep(5)
            continue

        SAGLIK["son_dongu"] = time.time()
        SAGLIK["npcap_yok"] = False
        try:
            model_hazir, son_egitim, son_temizlik = _pencereyi_isle(
                anlik, su_an, model_hazir, son_egitim, son_temizlik
            )
            SAGLIK["hata"] = ""
        except Exception as exc:
            import traceback

            SAGLIK["hata"] = f"{type(exc).__name__}: {exc}"
            print(f"[!] Pencere analizi basarisiz: {SAGLIK['hata']}")
            traceback.print_exc()
            time.sleep(1)


def pro_eklentisini_yukle() -> ProKancalari:
    """Use the private EduTrace Pro add-on when it is installed, else the free hooks."""
    if importlib.util.find_spec("edutrace_pro") is None:
        print("[*] EduTrace Pro modulu yok; ucretsiz surum calisiyor.")
        return ProKancalari(socketio)
    try:
        return importlib.import_module("edutrace_pro").kur(sys.modules[__name__])
    except Exception as exc:
        # A broken add-on must not take detection down with it
        print(f"[!] EduTrace Pro modulu yuklenemedi ({type(exc).__name__}: {exc}); ucretsiz surum calisiyor.")
        return ProKancalari(socketio)


pro = pro_eklentisini_yukle()

TEK_ORNEK_ADI = "EduTraceEngine"
_tek_ornek_tutamaci: Any = None


def tek_ornek_kilidi_al(ad: str = TEK_ORNEK_ADI) -> bool:
    """Whether this is the only engine running.

    A second engine would overwrite auth.token with a token the engine that
    owns port 5000 does not know, and the panel could never connect. That
    happens when the installer and the panel both start the engine at once.
    """
    global _tek_ornek_tutamaci
    if sys.platform != "win32":
        return True
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
    kernel32.CreateMutexW.restype = wintypes.HANDLE
    tutamac = kernel32.CreateMutexW(None, False, f"Global\\{ad}")
    hata = ctypes.get_last_error()
    # 183: another engine created it. 5: an elevated engine owns it and this
    # unelevated one may not open it, which also means one is already running.
    if hata in (183, 5):
        if tutamac:
            kernel32.CloseHandle(tutamac)
        return False
    if not tutamac:
        # Cannot create a lock at all: running unguarded beats not running
        print(f"[!] Tek kopya kilidi olusturulamadi (hata {hata}); devam ediliyor.")
        return True
    _tek_ornek_tutamaci = tutamac
    return True


def port_musait_mi(host: str, port: int) -> bool:
    """Whether the engine could listen on host:port right now."""
    try:
        with socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind((host, port))
        return True
    except OSError:
        return False


if __name__ == "__main__":
    # Build smoke test: `EduTraceEngine.exe --selftest <result-file>`. The exe is a GUI app, so
    # its exit code and stdout are unreliable for callers; the result goes into a file and the
    # build fails when that file is missing (an import crash before this point) or not "OK".
    if "--selftest" in sys.argv:
        _sonuc = sys.argv[sys.argv.index("--selftest") + 1:][:1]
        try:
            import aiohttp
            from google.genai import _api_client  # noqa: F401  (the 1.3.1/1.3.2 crash site)
            for _ad in ("ClientConnectorError", "ClientOSError", "ServerDisconnectedError"):
                getattr(aiohttp, _ad)
            import click
            import watchdog.observers.read_directory_changes  # noqa: F401  (file watcher, Windows backend)
            import tempfile
            from gunluk import DonenGunluk
            _gl = os.path.join(tempfile.gettempdir(), "edutrace-selftest.log")
            _g = DonenGunluk(_gl)
            click.echo(" * selftest", file=_g)  # same path as Flask's start banner
            click.echo(b" * selftest", file=_g)
            _metin = "OK"
        except BaseException as _hata:  # noqa: BLE001
            import traceback
            _metin = "FAIL\n" + traceback.format_exc()
        if _sonuc:
            with open(_sonuc[0], "w", encoding="utf-8") as _f:
                _f.write(_metin)
        sys.exit(0 if _metin == "OK" else 1)
    if not tek_ornek_kilidi_al():
        print("[*] EduTrace motoru zaten calisiyor; bu kopya kapaniyor.")
        sys.exit(0)
    print("EduTrace v1.5.1 [XDR ve AI Egitmen] Baslatiliyor...")
    print("-" * 75)
    print(f"[*] Sistem IP Adresi: {AKTIF_IP}")
    print("-" * 75)
    # Before the token is written: a second program on this port must not make us replace
    # the token the panel is using
    if not port_musait_mi(SERVER_HOST, SERVER_PORT):
        print(
            f"[!] {SERVER_HOST}:{SERVER_PORT} baska bir program tarafindan kullaniliyor; motor baslatilamadi. "
            "Programi kapatin ya da .env dosyasinda SERVER_PORT degerini degistirin."
        )
        sys.exit(2)
    AUTH_TOKEN = yetki_tokeni_olustur()
    if not AUTH_TOKEN:
        # Typically an unelevated copy: exit and release the single-instance lock
        # so the elevated engine (scheduled task) can start instead.
        print("[!] Motor yonetici olarak calismali; bu kopya kapaniyor.")
        sys.exit(1)
    print(f"[+] Panel yetki tokeni olusturuldu: {token_dosyasi_yolu()}")
    gemini_anahtarini_hazirla()

    threading.Thread(target=edutrace_sentinel_motoru, daemon=True).start()
    threading.Thread(target=canli_gorev_yoneticisi, daemon=True).start()
    threading.Thread(target=tehdit_listesi_guncelleyici, daemon=True).start()
    threading.Thread(target=saglik_yayincisi, daemon=True).start()
    threading.Thread(target=dosya_gelismis_dongusu, daemon=True).start()
    threading.Thread(target=zararli_listesi_dongusu, daemon=True).start()
    if uygulama_ayarlari.al(DOSYA_IZLEME_ANAHTARI, False):
        dosya_izleme_baslat()
    pro.baslat()
    print(f"[*] Radyo Kulesi Yayin Yapiyor -> IP: {SERVER_HOST} Port: {SERVER_PORT}")
    socketio.run(
        app,
        host=SERVER_HOST,
        port=SERVER_PORT,
        debug=False,
        use_reloader=False,
        allow_unsafe_werkzeug=True,
    )
