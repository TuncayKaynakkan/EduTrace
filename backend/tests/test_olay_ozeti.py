"""Incident summary: prompt, local fallback and the socket event."""

import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import edutrace_ultimate as et  # noqa: E402
from olay_gecmisi import GUN_SN, OlayGecmisi  # noqa: E402
from olay_gruplama import olaylari_grupla  # noqa: E402
from olay_ozeti import ISTEM_ALARM_SINIRI, olay_ozeti_istemi, varsayilan_olay_ozeti  # noqa: E402

TOKEN = "test-token-123"
T0 = 1_800_000_000.0


def _olay(adet=3, engellendi=True):
    uyarilar = [
        {
            "zaman": T0 + i * 10,
            "ip": "198.51.100.1",
            "saldiri_turu": "SYN Flood" if i % 2 == 0 else "Port Scan",
            "kaynak": "imza",
            "aciklama": "",
            "islem": f"islem-{i}",
            "engellendi": engellendi,
        }
        for i in range(adet)
    ]
    return olaylari_grupla(uyarilar)[0]


def test_istem_olayin_ozetini_icerir_iki_dilde():
    olay = _olay()
    tr = olay_ozeti_istemi(olay, "tr")
    en = olay_ozeti_istemi(olay, "en")
    for metin in (tr, en):
        assert "198.51.100.1" in metin
        assert "SYN Flood x2" in metin
        assert "islem-2" in metin
    assert "engellendi" in tr
    assert "blocked" in en
    assert "En fazla 120 kelime" in tr and "at most 120 words" in en


def test_istem_uzun_olayda_yalnizca_son_alarmlari_listeler():
    olay = _olay(adet=40)
    istem = olay_ozeti_istemi(olay, "tr")
    assert "islem-39" in istem
    assert f"islem-{40 - ISTEM_ALARM_SINIRI}" in istem
    assert f"islem-{40 - ISTEM_ALARM_SINIRI - 1}\n" not in istem
    assert "Alarm sayisi: 40" in istem  # the count still covers all of them


def test_varsayilan_ozet_anahtar_gerektirmez():
    olay = _olay(engellendi=False)
    tr = varsayilan_olay_ozeti(olay, "tr")
    en = varsayilan_olay_ozeti(olay, "en")
    assert "198.51.100.1" in tr and "yalnizca izlendi" in tr
    assert "only monitored" in en


def test_sure_metni_dakika_saniye_ve_ters_sure():
    from olay_ozeti import _sure_metni

    olay = {"baslangic": T0, "bitis": T0 + 135}
    assert _sure_metni(olay, "tr") == "2 dk 15 sn"
    assert _sure_metni(olay, "en") == "2 min 15 s"
    kisa = {"baslangic": T0, "bitis": T0 + 7}
    assert _sure_metni(kisa, "tr") == "7 sn"
    assert _sure_metni(kisa, "en") == "7 s"
    # bitis < baslangic (saat geri alindi) negatif sure gostermemeli
    ters = {"baslangic": T0, "bitis": T0 - 50}
    assert _sure_metni(ters, "tr") == "0 sn"


def test_istem_engellenmemis_olayi_izlendi_olarak_yazar():
    olay = _olay(engellendi=False)
    assert "Durum: yalnizca izlendi" in olay_ozeti_istemi(olay, "tr")
    assert "Status: monitored only" in olay_ozeti_istemi(olay, "en")


def test_varsayilan_ozet_engellenen_olayi_belirtir_ve_tursuz_olayda_cokmez():
    olay = _olay(engellendi=True)
    assert "engellendi" in varsayilan_olay_ozeti(olay, "tr")
    assert "was blocked" in varsayilan_olay_ozeti(olay, "en")
    turssuz = dict(olay, turler=[])
    assert "'?'" in varsayilan_olay_ozeti(turssuz, "tr")
    assert "(0 attack type(s) in total)" in varsayilan_olay_ozeti(turssuz, "en")


def test_motor_anahtarsiz_yerel_ozete_duser(monkeypatch):
    monkeypatch.setattr(et.egitici_motor, "client", None)
    monkeypatch.setattr(et, "CURRENT_LANG", "tr")
    assert "198.51.100.1" in et.egitici_motor.olay_ozeti_uret(_olay())


def test_motor_gemini_yaniti_yoksa_yerel_ozete_duser(monkeypatch):
    monkeypatch.setattr(et.egitici_motor, "client", object())
    monkeypatch.setattr(et.egitici_motor, "_gemini_dene", lambda p: None)
    assert "198.51.100.1" in et.egitici_motor.olay_ozeti_uret(_olay())


def test_motor_gemini_yanitini_dondurur(monkeypatch):
    istemler = []
    monkeypatch.setattr(et.egitici_motor, "client", object())
    monkeypatch.setattr(et.egitici_motor, "_gemini_dene", lambda p: (istemler.append(p), "ozet!")[1])
    assert et.egitici_motor.olay_ozeti_uret(_olay()) == "ozet!"
    assert "198.51.100.1" in istemler[0]


@pytest.fixture
def istemci(monkeypatch):
    monkeypatch.setattr(et, "AUTH_TOKEN", TOKEN)
    g = OlayGecmisi(":memory:")
    g.kaydet("198.51.100.1", "SYN Flood", "imza", "", "engellendi", True)
    monkeypatch.setattr(et, "olay_gecmisi", g)
    monkeypatch.setattr(et.egitici_motor, "olay_ozeti_uret", lambda olay: f"ozet {olay['ip']}")
    c = et.socketio.test_client(et.app, auth={"token": TOKEN})
    yield c
    c.disconnect()


def _bekle(c, ad="olay_ozeti"):
    for _ in range(50):
        gelen = [e["args"][0] for e in c.get_received() if e["name"] == ad]
        if gelen:
            return gelen[0]
        time.sleep(0.1)
    raise AssertionError("olay_ozeti gelmedi")


def test_olay_ozeti_istegi_olay_icin_ozet_dondurur(istemci):
    istemci.emit("gecmis_iste", {"gun": 1})
    gecmis = [e["args"][0] for e in istemci.get_received() if e["name"] == "gecmis"][0]
    olay_id = gecmis["olay_gruplari"][0]["id"]

    istemci.emit("olay_ozeti_iste", {"id": olay_id})
    yanit = _bekle(istemci)
    assert yanit == {"id": olay_id, "ozet": "ozet 198.51.100.1"}


def test_bilinmeyen_olay_icin_bos_ozet_doner(istemci):
    istemci.emit("olay_ozeti_iste", {"id": "yok@1"})
    assert _bekle(istemci) == {"id": "yok@1", "ozet": None}


@pytest.mark.parametrize("veri", [None, "x", 5, {}, {"id": None}])
def test_bozuk_istek_cokertmez(istemci, veri):
    istemci.emit("olay_ozeti_iste", veri)
    assert _bekle(istemci)["ozet"] is None


def test_yetkisiz_istemci_ozet_alamaz(monkeypatch):
    monkeypatch.setattr(et, "AUTH_TOKEN", TOKEN)
    c = et.socketio.test_client(et.app, auth={"token": TOKEN})
    et._yetkili_istemciler.clear()
    c.emit("olay_ozeti_iste", {"id": "x"})
    time.sleep(0.3)
    assert not [e for e in c.get_received() if e["name"] == "olay_ozeti"]
    c.disconnect()
