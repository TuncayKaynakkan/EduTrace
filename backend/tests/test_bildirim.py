"""Windows toast: text safety, the on/off switch and the rate limits."""

import base64
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ayarlar import GizliAyarlar  # noqa: E402
import bildirim  # noqa: E402
from bildirim import BildirimGonderici, toast_betigi  # noqa: E402


class Saat:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


@pytest.fixture
def kurulum(tmp_path):
    gosterilen = []
    saat = Saat()
    g = BildirimGonderici(
        GizliAyarlar(str(tmp_path / "ayarlar.json")),
        calistir=lambda betik: gosterilen.append(betik) or True,
        saat=saat,
        windows_mu=True,
    )
    return g, gosterilen, saat


def test_metin_xml_ve_powershell_icin_kacirilir():
    betik = toast_betigi("A", "x</text><script>' ; calc ; '")
    assert "</text><script>" not in betik
    assert "&lt;/text&gt;&lt;script&gt;" in betik
    # A single quote cannot close the PowerShell string
    govde = betik.split("$x.LoadXml('", 1)[1].split("')\n", 1)[0]
    assert govde.count("'") % 2 == 0 and "'" not in govde.replace("''", "")


def test_kontrol_karakterleri_ve_uzun_metin_kisaltilir():
    betik = toast_betigi("A", "satir1\r\nsatir2\x00" + "z" * 500)
    assert "\r" not in betik.split("LoadXml(")[1].split("\n")[0]
    assert "z" * (bildirim.MAKS_SATIR + 1) not in betik


def test_ilk_saldiri_bildirilir_baslik_engelleme_durumuna_gore(kurulum):
    g, gosterilen, _ = kurulum
    assert g.saldiri("198.51.100.7", "Port Taramasi", True) is True
    assert "saldırı engellendi" in gosterilen[0] and "198.51.100.7" in gosterilen[0]
    gosterilen.clear()
    assert g.saldiri("203.0.113.9", "Port Taramasi", False) is False  # general wait still running
    kurulum[2].t += bildirim.GENEL_BEKLEME_SN
    assert g.saldiri("203.0.113.9", "Port Taramasi", False) is True
    assert "saldırı tespit edildi" in gosterilen[0]


def test_ayni_adres_bekleme_suresince_tekrar_bildirilmez(kurulum):
    g, gosterilen, saat = kurulum
    assert g.saldiri("198.51.100.7", "Port Taramasi", True)
    saat.t += bildirim.IP_BEKLEME_SN - 1
    assert not g.saldiri("198.51.100.7", "Port Taramasi", True)
    saat.t += 2
    assert g.saldiri("198.51.100.7", "Port Taramasi", True)
    assert len(gosterilen) == 2


def test_kapaliyken_bildirilmez_ve_ayar_kalicidir(tmp_path):
    yol = str(tmp_path / "ayarlar.json")
    gosterilen = []
    g = BildirimGonderici(GizliAyarlar(yol), calistir=lambda b: gosterilen.append(b) or True, windows_mu=True)
    assert g.acik is True  # on by default
    g.ayarla(False)
    assert not g.saldiri("198.51.100.7", "Port Taramasi", True) and gosterilen == []
    assert BildirimGonderici(GizliAyarlar(yol), windows_mu=True).acik is False


def test_windows_disinda_hicbir_sey_calismaz(tmp_path):
    cagri = []
    g = BildirimGonderici(GizliAyarlar(str(tmp_path / "a.json")), calistir=cagri.append, windows_mu=False)
    assert not g.saldiri("198.51.100.7", "x", True) and not g.deneme()
    assert cagri == []


def test_deneme_anahtara_ve_sinira_takilmaz(kurulum):
    g, gosterilen, _ = kurulum
    g.ayarla(False)
    assert g.deneme() and g.deneme()
    assert len(gosterilen) == 2


def test_powershell_hatasi_saldiri_islemeyi_bozmaz(tmp_path):
    def patla(betik):
        raise OSError("powershell yok")

    g = BildirimGonderici(GizliAyarlar(str(tmp_path / "a.json")), calistir=patla, windows_mu=True)
    assert g.saldiri("198.51.100.7", "x", True) is False


def test_powershell_komutu_kodlanmis_ve_pencere_acmaz(monkeypatch):
    alinan = {}

    class Sonuc:
        returncode = 0

    def sahte_run(komut, **kw):
        alinan["komut"], alinan["kw"] = komut, kw
        return Sonuc()

    monkeypatch.setattr(bildirim.subprocess, "run", sahte_run)
    assert bildirim._powershell_calistir("Write-Output 'merhaba'") is True
    komut = alinan["komut"]
    assert komut[0] == "powershell.exe" and "-EncodedCommand" in komut
    assert base64.b64decode(komut[-1]).decode("utf-16-le") == "Write-Output 'merhaba'"
    assert alinan["kw"]["shell"] is False and alinan["kw"]["timeout"] == bildirim.ZAMAN_ASIMI_SN


def test_dosya_bildirimi_tr_en_ve_ayni_ad_icin_bekleme(kurulum):
    g, gosterilen, saat = kurulum
    assert g.dosya("Kotu.EXE", "bilinen zararlı") is True
    assert "şüpheli dosya" in gosterilen[-1]
    # ayni dosya adi (buyuk/kucuk harf farksiz) bekleme suresince tekrar bildirilmez
    saat.t += 1000
    assert g.dosya("kotu.exe", "bilinen zararlı") is True
    saat.t += 0.1
    assert g.dosya("kotu.exe", "x") is False
    saat.t += 1000
    assert g.dosya("baska.exe", "known bad", dil="en") is True
    assert "suspicious file" in gosterilen[-1]


def test_dosya_bildirimi_kapaliyken_veya_windows_disinda_yok(tmp_path):
    cagri = []
    g = BildirimGonderici(GizliAyarlar(str(tmp_path / "a.json")), calistir=cagri.append, windows_mu=True)
    g.ayarla(False)
    assert g.dosya("x.exe", "y") is False
    g2 = BildirimGonderici(GizliAyarlar(str(tmp_path / "b.json")), calistir=cagri.append, windows_mu=False)
    assert g2.dosya("x.exe", "y") is False
    assert cagri == []


def test_ingilizce_saldiri_ve_deneme_metinleri(kurulum):
    g, gosterilen, _ = kurulum
    assert g.saldiri("198.51.100.7", "Port Scan", False, dil="en") is True
    assert "attack detected" in gosterilen[-1] and "Port Scan from 198.51.100.7" in gosterilen[-1]
    assert g.deneme(dil="en") is True
    assert "Notifications are working." in gosterilen[-1]
