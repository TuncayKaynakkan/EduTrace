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


# --- quarantine over the socket ---------------------------------------------------------

@pytest.fixture
def karantina_ortami(monkeypatch, tmp_path):
    from hashlib import sha256
    from karantina import Karantina

    icerik = b"sahte zararli"
    f = tmp_path / "a.exe"
    f.write_bytes(icerik)
    hash_hex = sha256(icerik).hexdigest()
    monkeypatch.setattr(et, "karantina_deposu", Karantina(str(tmp_path / "kar"), GizliAyarlar(str(tmp_path / "k.json"))))
    # Run the background work inline so the test can look at the result
    monkeypatch.setattr(et._background_executor, "submit", lambda fn, *a, **k: fn(*a, **k))
    et.dosya_izleyici.uyarilar.clear()
    et.dosya_izleyici.uyarilar.append(di.DosyaUyarisi(str(f), "a.exe", hash_hex, "Test", "disk", 1.0))
    yield f, hash_hex
    et.dosya_izleyici.uyarilar.clear()


def test_uyarisi_olan_dosya_karantinaya_alinir_ve_geri_alinir(istemci, karantina_ortami):
    f, h = karantina_ortami
    istemci.emit("dosya_karantina_al", {"yol": str(f), "sha256": h})
    d = _alinan(istemci, "dosya_izleme")[-1]
    assert not f.exists() and len(d["karantina"]) == 1
    istemci.emit("dosya_karantina_geri_al", {"kimlik": d["karantina"][0]["kimlik"]})
    d = _alinan(istemci, "dosya_izleme")[-1]
    assert f.exists() and d["karantina"] == []


def test_uyarisiz_dosya_karantinaya_alinmaz(istemci, karantina_ortami, tmp_path):
    f, h = karantina_ortami
    baska = tmp_path / "baska.exe"
    baska.write_bytes(b"x")
    istemci.emit("dosya_karantina_al", {"yol": str(baska), "sha256": h})
    istemci.emit("dosya_karantina_al", {"yol": str(f), "sha256": "0" * 64})
    assert baska.exists() and f.exists()
    assert all(b["durum"] == "hata" for b in _alinan(istemci, "islem_bildirimi"))


def test_yetkisiz_istemci_karantinaya_alamaz(karantina_ortami):
    f, h = karantina_ortami
    c = et.socketio.test_client(et.app)
    if c.is_connected():
        c.emit("dosya_karantina_al", {"yol": str(f), "sha256": h})
    assert f.exists()


# --- Pro extras: Defender results and process matching ------------------------------------

@pytest.fixture
def gelismis_ortami(monkeypatch):
    import defender_sonuclari as ds
    import surec_eslestirme as se

    olaylar = []
    monkeypatch.setattr(et.socketio, "emit", lambda olay, veri=None, **_k: olaylar.append(olay))
    monkeypatch.setattr(et, "surec_eslesmeleri", [])
    et.defender_tespitleri.clear()
    cagrilar = {"defender": 0}

    def defender():
        cagrilar["defender"] += 1
        return [ds.DefenderTespiti(5, "2026-12-13T10:00:00Z", "Trojan:Test", "C:\\x\\a.exe", "Severe", "", False)]

    monkeypatch.setattr(et, "defender_son_tespitler", defender)
    eslesme = se.SurecEslesmesi(9, "a.exe", "C:\\x\\a.exe", "ab" * 32, "ayni_yol", ("203.0.113.9",))
    monkeypatch.setattr(et.surec_eslestirici, "tara", lambda yollar, hashler: [eslesme])
    et.dosya_izleyici._calisiyor.set()
    yield olaylar, cagrilar
    et.dosya_izleyici._calisiyor.clear()
    et.defender_tespitleri.clear()


def test_ucretsiz_surumde_gelismis_kontroller_calismaz(gelismis_ortami):
    olaylar, cagrilar = gelismis_ortami
    assert et.dosya_gelismis_tur() is False
    assert cagrilar["defender"] == 0 and olaylar == []
    d = et.dosya_izleme_durumu()
    assert d["gelismis"] is False and d["defender"] == [] and d["surecler"] == []


def test_pro_surumde_defender_ve_surec_eslesmesi_gelir(sahte_pro, gelismis_ortami):
    sahte_pro(gelismis=True)
    olaylar, cagrilar = gelismis_ortami
    assert et.dosya_gelismis_tur() is True
    d = et.dosya_izleme_durumu()
    assert d["gelismis"] is True
    assert d["defender"][0]["tehdit"] == "Trojan:Test"
    assert d["surecler"][0]["pid"] == 9 and d["surecler"][0]["uzak_adresler"] == ["203.0.113.9"]
    assert olaylar == ["dosya_izleme"]
    # Nothing new on the second pass: no repeated event
    assert et.dosya_gelismis_tur() is False and olaylar == ["dosya_izleme"]


def test_izleme_kapaliyken_pro_bile_calismaz(sahte_pro, gelismis_ortami):
    sahte_pro(gelismis=True)
    et.dosya_izleyici._calisiyor.clear()
    olaylar, cagrilar = gelismis_ortami
    assert et.dosya_gelismis_tur() is False and cagrilar["defender"] == 0
