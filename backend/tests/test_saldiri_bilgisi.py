"""Per-attack report texts: lookup, pack validation, download safety."""

import json
import os
import sys
from pathlib import Path

import pytest
import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import saldiri_bilgisi as sb  # noqa: E402

PAKET_DOSYASI = Path(__file__).resolve().parents[2] / "data" / "saldiri_bilgisi.json"


def _girdi(kimlik="yeni-saldiri", eslesme=("yeni saldiri",), metin="Aciklama"):
    blok = {"analiz": metin, "hasar": metin, "onlem": metin}
    return {"id": kimlik, "eslesme": list(eslesme), "tr": dict(blok), "en": dict(blok)}


def _paket(*girdiler, surum=1):
    return json.dumps({"surum": surum, "girdiler": list(girdiler)})


@pytest.fixture
def bilgi(tmp_path):
    return sb.SaldiriBilgisi(str(tmp_path), adres="https://ornek.invalid/paket.json")


@pytest.mark.parametrize(
    "ad, beklenen",
    [
        ("Gizli Ağ Taraması (Nmap Stealth Scan)", "gizli-tarama"),
        ("Gizli Ag Taramasi (Nmap Stealth Scan)", "gizli-tarama"),
        ("Yavas Ag Taramasi (Low & Slow Port Scan)", "yavas-tarama"),
        ("Agresif Port Taramasi (DDoS/Kesif)", "yavas-tarama"),
        ("TCP SYN Flood (DoS)", "syn-flood"),
        ("UDP Flood / DDoS", "udp-flood"),
        ("ICMP Ping Flood (DoS)", "icmp-flood"),
        ("Hedefli Saldiri: RDP (3389)", "rdp"),
        ("Hedefli Saldiri: SMB", "smb"),
        ("Yapay Zeka Anomali Tespiti", "anomali"),
    ],
)
def test_saldiri_adi_dogru_girdiye_gider(bilgi, ad, beklenen):
    assert bilgi.ara(ad)["id"] == beklenen


def test_bilinmeyen_saldiri_icin_none_doner(bilgi):
    assert bilgi.ara("Tamamen Yeni Bir Sey") is None
    assert bilgi.rapor("203.0.113.5", "Tamamen Yeni Bir Sey", "tr") is None


def test_rapor_ip_ve_saldiri_adini_ve_uc_bolumu_icerir(bilgi):
    tr = bilgi.rapor("203.0.113.5", "TCP SYN Flood (DoS)", "tr")
    en = bilgi.rapor("203.0.113.5", "TCP SYN Flood (DoS)", "en")
    for metin in (tr, en):
        assert "203.0.113.5" in metin and "TCP SYN Flood" in metin
        assert metin.count("[") == 3
    assert "Otomasyon Raporu" in tr and "Autonomous Incident Report" in en


def test_her_yerlesik_girdi_gecerli():
    assert all(sb.gecerli_girdi(g) is not None for g in sb.YERLESIK)


def test_yayinlanan_paket_gecerli():
    girdiler = sb.paketi_ayristir(PAKET_DOSYASI.read_text(encoding="utf-8"))
    ham = json.loads(PAKET_DOSYASI.read_text(encoding="utf-8"))["girdiler"]
    assert girdiler and len(girdiler) == len(ham)


@pytest.mark.parametrize(
    "bozuk",
    [
        _girdi(kimlik="Buyuk Harf"),
        _girdi(kimlik=""),
        _girdi(eslesme=("ab",)),  # too short: would match almost everything
        _girdi(eslesme=()),
        _girdi(metin="x" * (sb.MAKS_METIN + 1)),
        _girdi(metin=""),
        {**_girdi(), "tr": {"analiz": "a", "hasar": "b"}},
        {**_girdi(), "en": "metin"},
        {**_girdi(), "eslesme": [5]},
        "girdi degil",
    ],
)
def test_bozuk_girdi_reddedilir(bozuk):
    assert sb.gecerli_girdi(bozuk) is None


def test_paket_surumu_veya_bicimi_yanlissa_bos_doner():
    assert sb.paketi_ayristir(_paket(_girdi(), surum=2)) == []
    assert sb.paketi_ayristir("json degil") == []
    assert sb.paketi_ayristir("[1, 2]") == []
    assert sb.paketi_ayristir(json.dumps({"surum": 1, "girdiler": "x"})) == []


def test_gecersiz_girdiler_atlanir_gecerli_olanlar_kalir():
    liste = sb.paketi_ayristir(_paket(_girdi(kimlik="Kotu"), _girdi()))
    assert [g["id"] for g in liste] == ["yeni-saldiri"]


class SahteYanit:
    def __init__(self, icerik: bytes, hata=None):
        self.content = icerik
        self._hata = hata

    def raise_for_status(self):
        if self._hata:
            raise self._hata


def _indir(monkeypatch, yanit):
    def al(url, **_k):
        if isinstance(yanit, Exception):
            raise yanit
        return yanit

    monkeypatch.setattr(sb.requests, "get", al)


def test_indirilen_paket_yerlesigin_ustune_eklenir(bilgi, monkeypatch):
    _indir(monkeypatch, SahteYanit(_paket(_girdi()).encode()))
    bilgi.guncelle()
    assert bilgi.ara("Yeni Saldiri Turu")["id"] == "yeni-saldiri"
    assert bilgi.ara("TCP SYN Flood")["id"] == "syn-flood"  # built-in still there


def test_paket_ayni_kimlikli_yerlesik_metni_degistirir(bilgi, monkeypatch):
    yeni = _girdi(kimlik="syn-flood", eslesme=("syn flood",), metin="Guncel aciklama")
    _indir(monkeypatch, SahteYanit(_paket(yeni).encode()))
    bilgi.guncelle()
    assert "Guncel aciklama" in bilgi.rapor("203.0.113.5", "TCP SYN Flood", "tr")


def test_paket_yeniden_acilista_diskten_yuklenir(bilgi, monkeypatch, tmp_path):
    _indir(monkeypatch, SahteYanit(_paket(_girdi()).encode()))
    bilgi.guncelle()
    yeni_nesne = sb.SaldiriBilgisi(str(tmp_path))
    assert yeni_nesne.ara("Yeni Saldiri") is None  # nothing loaded until yukle()
    yeni_nesne.yukle()
    assert yeni_nesne.ara("Yeni Saldiri")["id"] == "yeni-saldiri"


@pytest.mark.parametrize(
    "yanit",
    [
        SahteYanit(b"cop veri"),
        SahteYanit(_paket(_girdi(kimlik="Kotu")).encode()),
        SahteYanit(b"x" * (sb.MAKS_BAYT + 1)),
        SahteYanit(b"", hata=requests.HTTPError("404")),
        requests.ConnectionError("ag yok"),
        SahteYanit(b"\xff\xfe"),
    ],
)
def test_kotu_indirme_dosyayi_ve_yerlesigi_bozmaz(bilgi, monkeypatch, tmp_path, yanit):
    _indir(monkeypatch, yanit)
    bilgi.guncelle()
    assert not os.path.exists(tmp_path / sb.DOSYA)
    assert bilgi.ara("TCP SYN Flood")["id"] == "syn-flood"


def test_iyi_paket_kotuyle_ezilmez(bilgi, monkeypatch, tmp_path):
    _indir(monkeypatch, SahteYanit(_paket(_girdi()).encode()))
    bilgi.guncelle()
    eski = (tmp_path / sb.DOSYA).read_text(encoding="utf-8")
    os.utime(tmp_path / sb.DOSYA, (1, 1))  # make it stale so the next call downloads again
    _indir(monkeypatch, SahteYanit(b"cop veri"))
    bilgi.guncelle()
    assert (tmp_path / sb.DOSYA).read_text(encoding="utf-8") == eski
    assert bilgi.ara("Yeni Saldiri")["id"] == "yeni-saldiri"


def test_taze_paket_tekrar_indirilmez(bilgi, monkeypatch):
    cagrilar = []

    def al(url, **_k):
        cagrilar.append(url)
        return SahteYanit(_paket(_girdi()).encode())

    monkeypatch.setattr(sb.requests, "get", al)
    bilgi.guncelle()
    bilgi.guncelle()
    assert len(cagrilar) == 1


def test_motor_gemini_yokken_ozel_rapor_uretir():
    import edutrace_ultimate as et

    rapor = et.EgiticiAsistanMotoru._varsayilan_rapor("203.0.113.5", "TCP SYN Flood (DoS)")
    assert "SYN" in rapor and "bağlantı tablosunu" in rapor.replace("\n", " ")
    genel = et.EgiticiAsistanMotoru._varsayilan_rapor("203.0.113.5", "Tamamen Yeni Bir Sey")
    assert "Tamamen Yeni Bir Sey" in genel  # unknown type still gets the generic report


def test_haftalik_taslak_yeni_maddeleri_secer_ve_rapor_yazar():
    from datetime import date

    from tools import saldiri_taslak as st

    katalog = {
        "vulnerabilities": [
            {"cveID": "CVE-2026-0001", "vendorProject": "Acme", "product": "VPN", "dateAdded": "2026-11-30",
             "shortDescription": "Uzaktan kod calistirma | tablo"},
            {"cveID": "CVE-2025-9999", "vendorProject": "Eski", "product": "Urun", "dateAdded": "2025-01-01"},
            {"cveID": "CVE-2026-0002", "vendorProject": "Bozuk", "product": "Tarih", "dateAdded": "yok"},
        ]
    }
    maddeler = st.yeni_maddeler(katalog, date(2026, 12, 1))
    assert [m["cveID"] for m in maddeler] == ["CVE-2026-0001"]
    metin = st.rapor_yaz(maddeler, [], date(2026, 12, 1))
    assert "CVE-2026-0001" in metin and "Acme VPN" in metin and "tablo" in metin
    assert metin.count("|") == 12  # the stray pipe in the description was replaced
    assert "yeni madde yok" in st.rapor_yaz([], [], date(2026, 12, 1))
