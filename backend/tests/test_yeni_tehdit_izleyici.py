"""The collected vulnerability records reach the running engine: as information only, never a block."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import edutrace_ultimate as et  # noqa: E402
import yeni_tehditler as yt  # noqa: E402
from haftalik_ozet import ozet_olustur  # noqa: E402

IP = "93.184.216.34"


def _paket(*kayitlar):
    return json.dumps({"kayitlar": list(kayitlar)})


def _kayit(kimlik="CVE-2026-1", port=443, siddet="KRITIK", urun="Ornek Urun"):
    return {"id": kimlik, "urun": urun, "ozet": "Ozet", "onlem": "Guncelle", "siddet": siddet,
            "agdan_gorunen_iz": f"TCP {port}", "dogrulama": "dogrulandi"}


class Yanit:
    def __init__(self, metin):
        self.content = metin.encode("utf-8")

    def raise_for_status(self):
        pass


def _izleyici(tmp_path, monkeypatch, *kayitlar, saat=lambda: 1000.0):
    monkeypatch.setattr(yt.requests, "get", lambda *a, **k: Yanit(_paket(*kayitlar)))
    izleyici = yt.YeniTehditIzleyici(str(tmp_path), saat=saat)
    izleyici.guncelle()
    return izleyici


def test_ayni_porttaki_kayitlar_tek_bildirimde_toplanir(tmp_path, monkeypatch):
    kayitlar = [_kayit(f"CVE-2026-{i}", siddet="ORTA") for i in range(9)] + [_kayit("CVE-2026-99")]
    bildirimler = _izleyici(tmp_path, monkeypatch, *kayitlar).kontrol({443, 50000})
    assert len(bildirimler) == 1
    port, adet, ornekler = bildirimler[0]
    assert (port, adet) == (443, 10)
    assert len(ornekler) == 3 and ornekler[0].startswith("CVE-2026-99")  # most severe first


def test_ayni_port_gunde_bir_kez_bildirilir(tmp_path, monkeypatch):
    an = [1000.0]
    izleyici = _izleyici(tmp_path, monkeypatch, _kayit(), saat=lambda: an[0])
    assert izleyici.kontrol({443})
    assert izleyici.kontrol({443}) == []
    an[0] += 24 * 3600 + 1
    assert izleyici.kontrol({443})


def test_bozuk_indirme_eski_dosyayi_bozmaz(tmp_path, monkeypatch):
    _izleyici(tmp_path, monkeypatch, _kayit())
    monkeypatch.setattr(yt.requests, "get", lambda *a, **k: Yanit("<html>"))
    monkeypatch.setattr(yt.YeniTehditIzleyici, "_eski_mi", lambda self: True)
    izleyici = yt.YeniTehditIzleyici(str(tmp_path))
    izleyici.guncelle()
    assert izleyici.kontrol({443})


@pytest.fixture
def motor(tmp_path, monkeypatch):
    olaylar, engellenen = [], []
    monkeypatch.setattr(et, "ENGELLENEN_IPLER", set())
    monkeypatch.setattr(et.socketio, "emit", lambda olay, veri=None, **_k: olaylar.append((olay, veri)))
    monkeypatch.setattr(et.firewall, "ip_engelle", lambda ip: engellenen.append(ip))
    monkeypatch.setattr(et, "yeni_tehdit_izleyici", _izleyici(tmp_path, monkeypatch, _kayit()))
    return olaylar, engellenen


def _pencere(ip, port):
    et._ip_isle(ip, {"p": 1, "pt": {port}, "udp_p": 0, "icmp_p": 0}, 1000.0, 1)


def test_internetten_gelen_baglanti_bilgi_uyarisi_uretir_ama_engellemez(motor):
    olaylar, engellenen = motor
    _pencere(IP, 443)
    bildirim = next(v for o, v in olaylar if o == "islem_bildirimi")
    assert bildirim["durum"] == "bilgi" and "CVE-2026-1" in bildirim["mesaj"]
    assert engellenen == [] and not et._atlanir_mi(IP)
    kayit = et.olay_gecmisi.listele(1)[0]
    assert (kayit["kaynak"], kayit["engellendi"]) == ("Bilgi", False)


def test_yerel_agdan_gelen_baglanti_bildirilmez(motor):
    olaylar, _ = motor
    _pencere("192.168.1.50", 443)
    assert not [o for o, _v in olaylar if o == "islem_bildirimi"]


def test_bilgi_kaydi_haftalik_ozette_alarm_sayilmaz(motor):
    _pencere(IP, 443)
    assert ozet_olustur(et.olay_gecmisi.listele(7))["toplam"] == 0
