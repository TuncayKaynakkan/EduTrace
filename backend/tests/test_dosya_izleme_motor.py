"""The file watcher as the engine exposes it: off by default, switched on over the socket."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import dosya_izleme as di  # noqa: E402
import edutrace_ultimate as et  # noqa: E402
from ayarlar import GizliAyarlar  # noqa: E402
from bildirim import BildirimGonderici  # noqa: E402

TOKEN = "test-token-123"


@pytest.fixture(autouse=True)
def _token(monkeypatch):
    monkeypatch.setattr(et, "AUTH_TOKEN", TOKEN)


@pytest.fixture
def istemci():
    c = et.socketio.test_client(et.app, auth={"token": TOKEN})
    assert c.is_connected()
    yield c
    c.disconnect()


@pytest.fixture
def sahte_izleme(monkeypatch):
    """Pretend this machine supports watching, without starting a real watcher."""
    cagrilar = []
    monkeypatch.setattr(et, "dosya_izleme_destekleniyor", lambda: True)
    monkeypatch.setattr(et.dosya_izleyici, "baslat", lambda kaynak=None: (cagrilar.append("baslat"), et.dosya_izleyici._calisiyor.set()))
    monkeypatch.setattr(et.dosya_izleyici, "durdur", lambda: (cagrilar.append("durdur"), et.dosya_izleyici._calisiyor.clear()))
    yield cagrilar
    et.dosya_izleyici._calisiyor.clear()


def _alinan(istemci, ad):
    return [e["args"][0] for e in istemci.get_received() if e["name"] == ad]


def test_varsayilan_kapali(istemci):
    istemci.emit("dosya_izleme_iste")
    d = _alinan(istemci, "dosya_izleme")[-1]
    assert d["acik"] is False and d["calisiyor"] is False and d["uyarilar"] == []


def test_desteklenmeyen_makinede_acilmaz_ve_ayar_yazilmaz(istemci, monkeypatch):
    monkeypatch.setattr(et, "dosya_izleme_destekleniyor", lambda: False)
    istemci.emit("dosya_izleme_kaydet", {"acik": True})
    d = _alinan(istemci, "dosya_izleme")[-1]
    assert d["acik"] is False and d["calisiyor"] is False
    assert et.uygulama_ayarlari.al(et.DOSYA_IZLEME_ANAHTARI, False) is False


def test_acik_onayla_acilir_ve_kapanir(istemci, sahte_izleme):
    istemci.emit("dosya_izleme_kaydet", {"acik": True})
    d = _alinan(istemci, "dosya_izleme")[-1]
    assert d["acik"] is True and d["calisiyor"] is True and sahte_izleme == ["baslat"]
    istemci.emit("dosya_izleme_kaydet", {"acik": False})
    d = _alinan(istemci, "dosya_izleme")[-1]
    assert d["acik"] is False and d["calisiyor"] is False and sahte_izleme == ["baslat", "durdur"]


def test_gecersiz_deger_yok_sayilir(istemci, sahte_izleme):
    istemci.emit("dosya_izleme_kaydet", {"acik": "evet"})
    istemci.emit("dosya_izleme_kaydet", "acik")
    assert sahte_izleme == []


def test_yetkisiz_istemci_acamaz(sahte_izleme):
    c = et.socketio.test_client(et.app)
    if c.is_connected():
        c.emit("dosya_izleme_kaydet", {"acik": True})
    assert sahte_izleme == []


def test_uyari_panele_gider_ve_bildirim_istenir(monkeypatch):
    olaylar, toastlar = [], []
    monkeypatch.setattr(et.socketio, "emit", lambda olay, veri=None, **_k: olaylar.append((olay, veri)))
    monkeypatch.setattr(et.bildirimci, "dosya", lambda ad, tespit, dil="tr": toastlar.append((ad, tespit)))
    u = di.DosyaUyarisi("C:\\x\\a.exe", "a.exe", "ab" * 32, "Bilinen zararlı yazılım", "surucu", 1.0)
    et.dosya_uyarisi_isle(u)
    assert olaylar == [("dosya_uyarisi", u.sozluk())] and toastlar == [("a.exe", "Bilinen zararlı yazılım")]


def test_bildirim_hatasi_uyariyi_engellemez(monkeypatch):
    olaylar = []
    monkeypatch.setattr(et.socketio, "emit", lambda olay, veri=None, **_k: olaylar.append(olay))

    def patla(*a, **k):
        raise OSError("toast yok")

    monkeypatch.setattr(et.bildirimci, "dosya", patla)
    et.dosya_uyarisi_isle(di.DosyaUyarisi("a.exe", "a.exe", "00" * 32, "x", "disk", 1.0))
    assert olaylar == ["dosya_uyarisi"]


def test_dosya_bildirimi_sinirlanir_ve_kapaliyken_gosterilmez(tmp_path):
    gosterilen, t = [], [1000.0]
    g = BildirimGonderici(GizliAyarlar(str(tmp_path / "a.json")), calistir=lambda b: gosterilen.append(b) or True,
                          saat=lambda: t[0], windows_mu=True)
    assert g.dosya("a.exe", "Bilinen zararlı yazılım") is True
    t[0] += 20
    assert g.dosya("A.EXE", "Bilinen zararlı yazılım") is False  # same file, within 5 minutes
    t[0] += 400
    assert g.dosya("a.exe", "Bilinen zararlı yazılım") is True
    g.ayarla(False)
    t[0] += 400
    assert g.dosya("b.exe", "x") is False and len(gosterilen) == 2
