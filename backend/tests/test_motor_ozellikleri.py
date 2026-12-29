"""Whitelist, notification and weekly summary as the engine uses them."""

import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import edutrace_ultimate as et  # noqa: E402

TOKEN = "test-token-123"
IP = "198.51.100.7"


@pytest.fixture(autouse=True)
def _token(monkeypatch):
    monkeypatch.setattr(et, "AUTH_TOKEN", TOKEN)


@pytest.fixture
def istemci():
    c = et.socketio.test_client(et.app, auth={"token": TOKEN})
    assert c.is_connected()
    yield c
    c.disconnect()


def _alinan(istemci, ad):
    return [e["args"][0] for e in istemci.get_received() if e["name"] == ad]


@pytest.fixture
def saldiri_ortami(monkeypatch):
    """_tehdit_isle with the firewall, intel and AI mocked; returns the emitted events."""
    olaylar, engellenen, toastlar = [], [], []
    monkeypatch.setattr(et, "ENGELLENEN_IPLER", set())
    monkeypatch.setattr(
        et.firewall, "ip_engelle",
        lambda ip: (engellenen.append(ip), et.firewall.FirewallResult(True, "engellendi"))[1],
    )
    monkeypatch.setattr(et.tehdit_listeleri, "kontrol_et", lambda ip: [])
    monkeypatch.setattr(et.egitici_motor, "tavsiye_uret", lambda *a, **k: "rapor")
    monkeypatch.setattr(et.socketio, "emit", lambda olay, veri=None, **_k: olaylar.append((olay, veri)))
    monkeypatch.setattr(et._background_executor, "submit", lambda f, *a: f(*a))
    monkeypatch.setattr(et.bildirimci, "saldiri", lambda *a: toastlar.append(a) or True)
    return olaylar, engellenen, toastlar


def _saldiri():
    et._tehdit_isle(IP, "kotu.exe", None, "TCP SYN Flood (DoS)", "", et.KAYNAK_IMZA)


def test_beyaz_listedeki_ip_alarm_uretmez_gecmise_yazmaz_bildirmez(saldiri_ortami):
    olaylar, engellenen, toastlar = saldiri_ortami
    et.beyaz_liste.ekle(IP)
    _saldiri()
    assert olaylar == [] and engellenen == [] and toastlar == []
    assert et.olay_gecmisi.listele(1) == []


def test_ucretsiz_surumde_beyaz_liste_ag_araligini_da_kapsar(saldiri_ortami):
    olaylar, _, _ = saldiri_ortami
    et.beyaz_liste.ekle("198.51.100.0/24")
    _saldiri()
    assert olaylar == []


def test_pro_beyaz_listesi_de_gecerli_kalir(saldiri_ortami, sahte_pro):
    olaylar, _, _ = saldiri_ortami
    sahte_pro(beyaz_liste={IP})
    _saldiri()
    assert olaylar == []


def test_beyaz_liste_disindaki_ip_islenir_ve_bildirilir(saldiri_ortami):
    olaylar, _, toastlar = saldiri_ortami
    et.beyaz_liste.ekle("203.0.113.9")
    _saldiri()
    assert any(o == "islem_sonucu" for o, _ in olaylar)
    # Free edition does not block by itself, so the toast must not claim it did
    assert toastlar == [(IP, "TCP SYN Flood (DoS)", False, et.CURRENT_LANG)]


def test_pro_firewall_engelleyince_bildirim_engellendi_der(saldiri_ortami, sahte_pro):
    _, engellenen, toastlar = saldiri_ortami
    sahte_pro(firewall=True)
    _saldiri()
    assert engellenen == [IP]
    assert toastlar[0][2] is True


def test_ucretsiz_surumde_gecmis_engellendi_demez(saldiri_ortami):
    _saldiri()
    # Nothing was blocked, so the history (and the weekly summary built from it) must not say so
    assert [o["engellendi"] for o in et.olay_gecmisi.listele(1)] == [False]


def test_pro_firewall_engelleyince_gecmis_engellendi_der(saldiri_ortami, sahte_pro):
    sahte_pro(firewall=True)
    _saldiri()
    assert [o["engellendi"] for o in et.olay_gecmisi.listele(1)] == [True]


def test_bildirim_hatasi_saldiri_yanitini_bozmaz(saldiri_ortami, monkeypatch):
    olaylar, _, _ = saldiri_ortami

    def patla(*a):
        raise RuntimeError("toast patladi")

    monkeypatch.setattr(et.bildirimci, "saldiri", patla)
    monkeypatch.setattr(et._background_executor, "submit", lambda f, *a: None)
    _saldiri()  # executor swallows the toast; the response and history are already done
    assert any(o == "islem_sonucu" for o, _ in olaylar)
    assert len(et.olay_gecmisi.listele(1)) == 1


def test_panel_beyaz_liste_ekler_listeler_cikarir(istemci):
    istemci.emit("beyaz_liste_ekle", {"ip": IP, "not": "NAS"})
    assert any(b["durum"] == "basarili" for b in _alinan(istemci, "islem_bildirimi"))
    istemci.emit("beyaz_liste_iste")
    liste = _alinan(istemci, "beyaz_liste")[-1]
    assert [k["girdi"] for k in liste] == [IP] and liste[0]["not"] == "NAS"
    assert et.beyaz_liste.icerir(IP)

    istemci.emit("beyaz_liste_cikar", {"ip": IP})
    assert not et.beyaz_liste.icerir(IP)
    assert _alinan(istemci, "beyaz_liste")[-1] == []


def test_panel_cok_genis_ya_da_gecersiz_girdiyi_reddeder(istemci):
    for ham in ("0.0.0.0/0", "abc", "", 5, None):
        istemci.emit("beyaz_liste_ekle", {"ip": ham})
    istemci.emit("beyaz_liste_ekle", "ip degil")
    bildirimler = _alinan(istemci, "islem_bildirimi")
    assert bildirimler and all(b["durum"] == "hata" for b in bildirimler)
    assert et.beyaz_liste.listele() == []


def test_yetkisiz_istemci_beyaz_listeye_ekleyemez():
    c = et.socketio.test_client(et.app)  # no token
    if c.is_connected():
        c.emit("beyaz_liste_ekle", {"ip": IP})
    assert et.beyaz_liste.listele() == []


def test_bildirim_ayari_okunur_ve_degistirilir(istemci):
    istemci.emit("bildirim_ayari_iste")
    assert _alinan(istemci, "bildirim_ayari")[-1]["acik"] is True
    istemci.emit("bildirim_ayari_kaydet", {"acik": False})
    assert _alinan(istemci, "bildirim_ayari")[-1]["acik"] is False
    assert et.bildirimci.acik is False
    # Anything but a real boolean is ignored
    istemci.emit("bildirim_ayari_kaydet", {"acik": "evet"})
    assert et.bildirimci.acik is False


def test_haftalik_ozet_gecmisten_hesaplanir_ve_simulasyonu_saymaz(istemci):
    et.olay_gecmisi.kaydet(IP, "Port Taramasi", "imza", "", "x", True)
    et.olay_gecmisi.kaydet(IP, "Port Taramasi", "imza", "", "x", False)
    et.olay_gecmisi.kaydet("203.0.113.42", "Test", "Simulasyon", "", "x", True)
    istemci.emit("haftalik_ozet_iste")
    ozet = _alinan(istemci, "haftalik_ozet")[-1]
    assert ozet["toplam"] == 2 and ozet["engellenen"] == 1
    assert ozet["adresler"][0]["ip"] == IP
    assert ozet["gunluk"][-1]["adet"] == 2
    assert "Bu hafta 2 alarm" in ozet["metin"] or "This week: 2 alerts" in ozet["metin"]
