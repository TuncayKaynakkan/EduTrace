"""The Gemini report must neither stall the response to an attack nor claim a block that never happened."""

import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import edutrace_ultimate as et  # noqa: E402

IP = "198.51.100.7"


@pytest.fixture
def ortam(monkeypatch):
    olaylar = []
    monkeypatch.setattr(et, "ENGELLENEN_IPLER", set())
    monkeypatch.setattr(et.tehdit_listeleri, "kontrol_et", lambda ip: [])
    monkeypatch.setattr(et.socketio, "emit", lambda olay, veri=None, **_k: olaylar.append((olay, veri)))
    monkeypatch.setattr(et._background_executor, "submit", lambda f, *a: f(*a))
    return olaylar


def _saldiri():
    et._tehdit_isle(IP, "kotu.exe", None, "TCP SYN Flood (DoS)", "", et.KAYNAK_IMZA)


def test_alarm_rapor_beklenmeden_kaydedilir(monkeypatch, ortam):
    bekleyen = []
    monkeypatch.setattr(et._rapor_executor, "submit", lambda f, *a: bekleyen.append((f, a)))
    monkeypatch.setattr(et.egitici_motor, "tavsiye_uret", lambda *a, **k: "rapor")
    _saldiri()
    assert [k["ip"] for k in et.olay_gecmisi.listele(1)] == [IP]
    assert not [o for o, _ in ortam if o == "islem_sonucu"]
    for f, a in bekleyen:
        f(*a)
    assert next(v for o, v in ortam if o == "islem_sonucu")["egitici_rapor"] == "rapor"


def test_rapor_hata_verse_de_alarm_panele_gider(monkeypatch, ortam):
    def patla(*a, **k):
        raise RuntimeError("gemini yok")

    monkeypatch.setattr(et.egitici_motor, "tavsiye_uret", patla)
    _saldiri()
    assert next(v for o, v in ortam if o == "islem_sonucu")["egitici_rapor"]


def test_gemini_istegi_ortak_havuz_doluyken_de_calisir(monkeypatch):
    class Modeller:
        def generate_content(self, **_k):
            return type("Yanit", (), {"text": "yanit"})()

    monkeypatch.setattr(et.egitici_motor, "client", type("Istemci", (), {"models": Modeller()})())
    monkeypatch.setattr(et.egitici_motor, "model_adi", "deneme", raising=False)
    monkeypatch.setattr(et, "GEMINI_TIMEOUT", 2)
    birak = threading.Event()
    isler = [et._background_executor.submit(birak.wait, 10) for _ in range(4)]
    try:
        assert et.egitici_motor._gemini_dene("soru") == "yanit"
    finally:
        birak.set()
        for i in isler:
            i.result()


@pytest.mark.parametrize("dil", ["tr", "en"])
@pytest.mark.parametrize("engellendi", [False, True])
def test_gemini_istemi_engel_durumunu_dogru_anlatir(monkeypatch, dil, engellendi):
    istemler = []
    monkeypatch.setattr(et, "CURRENT_LANG", dil)
    monkeypatch.setattr(et.egitici_motor, "client", object())
    monkeypatch.setattr(et.egitici_motor, "_gemini_dene", lambda p: istemler.append(p) or "x")
    et.egitici_motor.tavsiye_uret("a.exe", IP, "", saldiri_turu="SYN Flood", engellendi=engellendi)
    istem = istemler[0]
    engellenmedi = {"tr": "ENGELLENMEDİ", "en": "NOT blocked"}[dil]
    assert (engellenmedi in istem) is (not engellendi)


def test_alarm_engel_sonucunu_rapora_iletir(monkeypatch, ortam, sahte_pro):
    gelen = []
    monkeypatch.setattr(et.egitici_motor, "tavsiye_uret", lambda *a, **k: gelen.append(k["engellendi"]) or "r")
    monkeypatch.setattr(
        et.firewall, "ip_engelle", lambda ip: et.firewall.FirewallResult(True, "engellendi")
    )
    _saldiri()
    sahte_pro(firewall=True)
    _saldiri()
    assert gelen == [False, True]
