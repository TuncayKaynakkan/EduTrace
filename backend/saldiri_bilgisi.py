"""Attack knowledge base for the report shown when Gemini is not connected.

Every attack type gets its own explanation (what it is, what it could cause, how to
prevent it) instead of one generic text. A built-in set ships with the engine; an
updated pack is downloaded every 12 hours like the threat lists and merged over it,
so new attack types reach users without a new installer.

The pack is data only: strict schema, size limits, plain strings. A broken or
poisoned download is ignored and the built-in set keeps working.
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
from typing import Any

import requests

DOSYA = "saldiri_bilgisi.json"
PAKET_ADRESI = "https://raw.githubusercontent.com/TuncayKaynakkan/EduTrace/main/data/saldiri_bilgisi.json"
YENILEME_SN = 12 * 3600
INDIRME_ZAMAN_ASIMI = 15
KULLANICI_AJANI = "EduTrace/1.2 (+https://github.com/TuncayKaynakkan/EduTrace)"

MAKS_BAYT = 256 * 1024
MAKS_GIRDI = 200
MAKS_METIN = 1200
# Shorter keywords would match almost every attack name and hijack the lookup
EN_KISA_ANAHTAR = 3
ALANLAR = ("analiz", "hasar", "onlem")
_KIMLIK = re.compile(r"^[a-z0-9-]{1,40}$")
_TR = str.maketrans("ğüşıöçĞÜŞİÖÇ", "gusiocGUSIOC")


def normallestir(metin: str) -> str:
    """Lower-case ASCII form, so 'Gizli Ağ Taraması' and 'gizli ag taramasi' are the same."""
    return metin.translate(_TR).lower()


def _girdi(kimlik: str, eslesme: list[str], tr: tuple[str, str, str], en: tuple[str, str, str]) -> dict[str, Any]:
    return {
        "id": kimlik,
        "eslesme": eslesme,
        "tr": dict(zip(ALANLAR, tr)),
        "en": dict(zip(ALANLAR, en)),
    }


YERLESIK: list[dict[str, Any]] = [
    _girdi(
        "gizli-tarama",
        ["gizli ag", "stealth", "nmap", "xmas", "null scan", "fin scan"],
        (
            "Saldırgan, güvenlik duvarlarının ve basit günlük kayıtlarının fark etmediği alışılmadık TCP bayrak "
            "kombinasyonlarıyla (NULL, FIN, XMAS) hangi portların açık olduğunu yokluyor. Bağlantıyı tamamlamadığı için "
            "normal bir erişim gibi görünmez; amaç hedefi haritalamaktır.",
            "Açık portlar ve çalışan servisler çıkarılır. Bu bilgi, bir sonraki adımda zafiyetli bir servise yönelik "
            "sızma denemesinin zeminini hazırlar.",
            "Kullanmadığınız portları güvenlik duvarında kapatın, anormal bayrak kombinasyonlarını (SYN+FIN, NULL) "
            "düşüren kurallar uygulayın ve açık servislerin güncel olduğundan emin olun.",
        ),
        (
            "The attacker probes which ports are open using unusual TCP flag combinations (NULL, FIN, XMAS) that "
            "simple firewalls and logs miss. The connection is never completed, so it does not look like normal "
            "access; the goal is to map the target.",
            "Open ports and running services are revealed. That knowledge prepares the next step: an intrusion attempt "
            "against a vulnerable service.",
            "Close unused ports on the firewall, drop abnormal flag combinations (SYN+FIN, NULL) and keep every "
            "exposed service up to date.",
        ),
    ),
    _girdi(
        "yavas-tarama",
        ["yavas ag", "low & slow", "low and slow", "port tarama", "port scan", "kesif", "recon"],
        (
            "Saldırgan çok sayıda portu kısa sürede değil, uzun bir zamana yayarak yokluyor. Böylece eşik tabanlı "
            "algılamaların altında kalmaya çalışır; bu keşif aşamasıdır.",
            "Hedefte hangi servislerin açık olduğu öğrenilir ve zafiyetli olanlara yönelik hedefli saldırı başlayabilir.",
            "Dışarıya açık servis sayısını en aza indirin, gereksiz portları kapatın, tekrarlayan yoklamaları "
            "güvenlik duvarında kaynak IP'ye göre engelleyin.",
        ),
        (
            "The attacker probes many ports slowly over a long period instead of all at once, trying to stay below "
            "threshold-based detection. This is the reconnaissance phase.",
            "The attacker learns which services are open and can start a targeted attack on the vulnerable ones.",
            "Minimise the number of exposed services, close unneeded ports and block repeat probers by source IP "
            "on the firewall.",
        ),
    ),
    _girdi(
        "syn-flood",
        ["syn flood"],
        (
            "Saldırgan çok sayıda yarım açık TCP bağlantı isteği (SYN) göndererek sunucunun bağlantı tablosunu "
            "doldurmaya çalışıyor; bu bir hizmet engelleme (DoS) saldırısıdır.",
            "Bağlantı tablosu dolunca meşru kullanıcılar bağlanamaz, servis yavaşlar veya yanıt vermez hale gelir.",
            "SYN cookies etkinleştirin, bağlantı hızı sınırı koyun, mümkünse DDoS koruması olan bir ağ geçidi kullanın "
            "ve saldıran kaynakları güvenlik duvarında engelleyin.",
        ),
        (
            "The attacker sends a flood of half-open TCP connection requests (SYN) to fill the server's connection "
            "table. This is a denial-of-service (DoS) attack.",
            "Once the table is full, legitimate users cannot connect and the service slows down or stops responding.",
            "Enable SYN cookies, rate-limit connections, use a gateway with DDoS protection where possible and block "
            "the attacking sources on the firewall.",
        ),
    ),
    _girdi(
        "udp-flood",
        ["udp flood", "ddos", "amplification"],
        (
            "Saldırgan hedefe çok sayıda UDP paketi göndererek bant genişliğini ve işlemciyi tüketmeye çalışıyor. "
            "DNS gibi açık servisler yansıtma ve büyütme için de kötüye kullanılabilir.",
            "Ağ bağlantısı doyar, servisler yanıt veremez, bilgisayar yavaşlar.",
            "Gereksiz UDP servislerini kapatın, hız sınırı uygulayın, açık DNS çözücüleri bırakmayın ve "
            "internet sağlayıcınızın DDoS korumasından yararlanın.",
        ),
        (
            "The attacker sends a large number of UDP packets to exhaust bandwidth and CPU. Open services such as DNS "
            "can also be abused for reflection and amplification.",
            "The network link saturates, services stop responding and the machine slows down.",
            "Turn off unneeded UDP services, apply rate limits, do not run open DNS resolvers and use your ISP's "
            "DDoS protection.",
        ),
    ),
    _girdi(
        "icmp-flood",
        ["icmp", "ping flood"],
        (
            "Saldırgan çok sayıda ping (ICMP echo) isteğiyle ağınızı ve bilgisayarınızı meşgul etmeye çalışıyor.",
            "Bant genişliği ve işlemci tüketilir; ağ yavaşlar ve servisler geç yanıt verir.",
            "Dışarıdan gelen ICMP echo isteklerini güvenlik duvarında sınırlayın veya kapatın ve saldıran kaynağı engelleyin.",
        ),
        (
            "The attacker keeps your network and machine busy with a flood of ping (ICMP echo) requests.",
            "Bandwidth and CPU are consumed; the network slows down and services respond late.",
            "Rate-limit or block inbound ICMP echo requests on the firewall and block the attacking source.",
        ),
    ),
    _girdi(
        "rdp",
        ["rdp"],
        (
            "Uzak Masaüstü (RDP, port 3389) servisine yönelik deneme: saldırgan parolaları tahmin ederek veya açıkları "
            "kullanarak bilgisayarınıza girmeye çalışıyor. Fidye yazılımı saldırılarının en yaygın giriş yollarından biridir.",
            "Giriş başarılı olursa saldırgan bilgisayarınızı tamamen kontrol edebilir, veri çalabilir veya dosyalarınızı şifreleyebilir.",
            "RDP'yi internete açmayın, VPN arkasına alın, güçlü parola ve çok adımlı doğrulama kullanın, "
            "ağ düzeyinde kimlik doğrulamayı (NLA) açın ve Windows güncellemelerini yapın.",
        ),
        (
            "An attempt on Remote Desktop (RDP, port 3389): the attacker guesses passwords or uses exploits to get into "
            "your machine. It is one of the most common entry points for ransomware.",
            "If it succeeds, the attacker can take full control, steal data or encrypt your files.",
            "Do not expose RDP to the internet, put it behind a VPN, use strong passwords with multi-factor "
            "authentication, enable Network Level Authentication and keep Windows updated.",
        ),
    ),
    _girdi(
        "smb",
        ["smb"],
        (
            "Windows dosya paylaşımı (SMB, port 445) servisine yönelik deneme. Bu servis geçmişte WannaCry gibi "
            "solucanların ve fidye yazılımlarının yayılmasında kullanıldı.",
            "Zafiyetli veya zayıf korunan bir sistemde uzaktan kod çalıştırma, ağda yayılma ve dosya şifreleme olabilir.",
            "SMB'yi internete açmayın, SMBv1'i kapatın, güncellemeleri yükleyin ve paylaşımlara güçlü parola verin.",
        ),
        (
            "An attempt on Windows file sharing (SMB, port 445). This service was used by worms and ransomware such as "
            "WannaCry to spread.",
            "On a vulnerable or weakly protected system it can lead to remote code execution, lateral spread and "
            "file encryption.",
            "Never expose SMB to the internet, disable SMBv1, install updates and protect shares with strong passwords.",
        ),
    ),
    _girdi(
        "ssh-telnet",
        ["ssh", "telnet"],
        (
            "Uzaktan yönetim servisine (SSH veya Telnet) yönelik parola deneme saldırısı. Telnet şifresiz çalıştığı için "
            "ağı dinleyen herkes parolayı görebilir.",
            "Parola tahmin edilirse saldırgan komut satırı erişimi kazanır ve sistemi yönetir.",
            "Telnet'i kapatın, SSH'ta parola yerine anahtar kullanın, kök girişini engelleyin ve deneme sayısını sınırlayın.",
        ),
        (
            "A password-guessing attack on a remote administration service (SSH or Telnet). Telnet is unencrypted, so "
            "anyone listening on the network can read the password.",
            "If the password is guessed, the attacker gets command-line access and controls the system.",
            "Disable Telnet, use keys instead of passwords for SSH, block root login and limit login attempts.",
        ),
    ),
    _girdi(
        "anomali",
        ["anomali", "anomaly", "supheli ag"],
        (
            "Yapay zeka modeli, bu IP'nin trafiğinin normal davranıştan belirgin biçimde saptığını gördü. Bu kesin bir "
            "saldırı kanıtı değildir; olağan dışı bir davranıştır ve incelenmelidir.",
            "Gerçek bir saldırıysa keşif, veri sızdırma veya bir saldırı öncesi hazırlık olabilir; değilse yanlış alarmdır.",
            "IP'yi tanıyıp tanımadığınızı kontrol edin; tanımıyorsanız engelleyin, tanıyorsanız beyaz listeye ekleyin. "
            "Alarm tekrar ederse ayrıntılı olarak inceleyin.",
        ),
        (
            "The AI model saw this IP's traffic deviate clearly from normal behaviour. This is not proof of an attack; "
            "it is unusual behaviour that deserves a look.",
            "If it is a real attack it could be reconnaissance, data exfiltration or preparation for a later attack; "
            "otherwise it is a false alarm.",
            "Check whether you recognise the IP; block it if not, allow-list it if so. Investigate further if "
            "the alert repeats.",
        ),
    ),
]


def gecerli_girdi(ham: Any) -> dict[str, Any] | None:
    """The entry if it fits the schema, otherwise None. Only plain, bounded strings pass."""
    if not isinstance(ham, dict):
        return None
    kimlik, eslesme = ham.get("id"), ham.get("eslesme")
    if not isinstance(kimlik, str) or not _KIMLIK.match(kimlik):
        return None
    if not isinstance(eslesme, list) or not 1 <= len(eslesme) <= 10:
        return None
    anahtarlar = []
    for kelime in eslesme:
        if not isinstance(kelime, str):
            return None
        kelime = normallestir(kelime).strip()
        if not EN_KISA_ANAHTAR <= len(kelime) <= 60:
            return None
        anahtarlar.append(kelime)
    sonuc: dict[str, Any] = {"id": kimlik, "eslesme": anahtarlar}
    for dil in ("tr", "en"):
        blok = ham.get(dil)
        if not isinstance(blok, dict):
            return None
        temiz = {}
        for alan in ALANLAR:
            metin = blok.get(alan)
            if not isinstance(metin, str) or not 1 <= len(metin.strip()) <= MAKS_METIN:
                return None
            temiz[alan] = metin.strip()
        sonuc[dil] = temiz
    return sonuc


def paketi_ayristir(metin: str) -> list[dict[str, Any]]:
    """Valid entries of a downloaded pack; [] when the file is not a pack at all."""
    try:
        veri = json.loads(metin)
    except ValueError:
        return []
    if not isinstance(veri, dict) or veri.get("surum") != 1:
        return []
    girdiler = veri.get("girdiler")
    if not isinstance(girdiler, list):
        return []
    temiz = (gecerli_girdi(g) for g in girdiler[:MAKS_GIRDI])
    return [g for g in temiz if g is not None]


class SaldiriBilgisi:
    """Built-in attack texts plus the downloaded pack, with lookup by attack name."""

    def __init__(self, klasor: str, adres: str = PAKET_ADRESI) -> None:
        self.klasor = klasor
        self.adres = adres
        self._kilit = threading.Lock()
        self._girdiler: dict[str, dict[str, Any]] = {}
        self._kur([])

    def _yol(self) -> str:
        return os.path.join(self.klasor, DOSYA)

    def _kur(self, paket: list[dict[str, Any]]) -> None:
        girdiler = {}
        for ham in YERLESIK:
            g = gecerli_girdi(ham)
            if g is not None:
                girdiler[g["id"]] = g
        for g in paket:
            girdiler[g["id"]] = g  # the pack wins over the built-in text of the same id
        with self._kilit:
            self._girdiler = girdiler

    def yukle(self) -> None:
        """(Re)load the downloaded pack from disk, if there is one."""
        try:
            with open(self._yol(), encoding="utf-8") as f:
                paket = paketi_ayristir(f.read())
        except OSError:
            paket = []
        self._kur(paket)
        print(f"[+] Saldiri bilgisi: {len(self._girdiler)} saldiri turu ({len(paket)} guncel paketten).")

    def _eski_mi(self) -> bool:
        try:
            return time.time() - os.path.getmtime(self._yol()) > YENILEME_SN
        except OSError:
            return True

    def guncelle(self) -> None:
        """Download the pack when it is older than 12 hours; a bad download changes nothing."""
        if self._eski_mi():
            try:
                os.makedirs(self.klasor, exist_ok=True)
                yanit = requests.get(self.adres, timeout=INDIRME_ZAMAN_ASIMI, headers={"User-Agent": KULLANICI_AJANI})
                yanit.raise_for_status()
                if len(yanit.content) > MAKS_BAYT:
                    raise OSError(f"paket cok buyuk ({len(yanit.content)} bayt)")
                metin = yanit.content.decode("utf-8")
                if not paketi_ayristir(metin):
                    raise ValueError("gecerli girdi yok")
                gecici = self._yol() + ".tmp"
                with open(gecici, "w", encoding="utf-8") as f:
                    f.write(metin)
                os.replace(gecici, self._yol())
            except (requests.RequestException, OSError, ValueError) as exc:
                print(f"[!] Saldiri bilgisi indirilemedi: {exc}")
        self.yukle()

    def ara(self, saldiri_turu: str) -> dict[str, Any] | None:
        """The entry whose longest keyword appears in the attack name; None when nothing fits."""
        ad = normallestir(saldiri_turu)
        en_iyi, en_uzun = None, 0
        with self._kilit:
            girdiler = list(self._girdiler.values())
        for g in girdiler:
            for kelime in g["eslesme"]:
                if kelime in ad and len(kelime) > en_uzun:
                    en_iyi, en_uzun = g, len(kelime)
        return en_iyi

    def rapor(self, hedef_ip: str, saldiri_turu: str, dil: str) -> str | None:
        """The three-part report for this attack type, or None so the caller uses its generic text."""
        g = self.ara(saldiri_turu)
        if g is None:
            return None
        if dil == "en":
            b = g["en"]
            return (
                "EduTrace Autonomous Incident Report:\n\n"
                f"1. [Attack Analysis]: '{saldiri_turu}' pattern detected from {hedef_ip}. {b['analiz']}\n"
                f"2. [Potential Impact]: {b['hasar']}\n"
                f"3. [Prevention Strategy]: {b['onlem']}"
            )
        b = g["tr"]
        return (
            "EduTrace Otomasyon Raporu:\n\n"
            f"1. [Saldırının Analizi]: {hedef_ip} adresinden '{saldiri_turu}' kalıbı tespit edildi. {b['analiz']}\n"
            f"2. [Olası Hasar]: {b['hasar']}\n"
            f"3. [Gelecek Önlemi]: {b['onlem']}"
        )
