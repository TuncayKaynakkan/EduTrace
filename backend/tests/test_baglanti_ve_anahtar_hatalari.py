"""_baglantilar, surec_bilgisi_al, canli_gorev_yoneticisi ve anahtar kaydi hata yollari."""

import sys
from pathlib import Path
from types import SimpleNamespace

import psutil
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import edutrace_ultimate as et  # noqa: E402
from gizli import GizliHata  # noqa: E402


# conftest her testte _baglantilar'i taklitle degistirir; gercek islevi burada sakla
_GERCEK_BAGLANTILAR = et._baglantilar


class _Durdur(Exception):
    pass


def _baglanti(ip, pid, durum="ESTABLISHED"):
    raddr = SimpleNamespace(ip=ip, port=443) if ip else None
    return SimpleNamespace(raddr=raddr, pid=pid, status=durum)


def test_baglantilar_erisim_reddinde_bos_liste_doner(monkeypatch):
    def reddet(kind):
        raise psutil.AccessDenied()

    monkeypatch.setattr(psutil, "net_connections", reddet)
    assert _GERCEK_BAGLANTILAR() == []


def test_baglantilar_os_hatasinda_bos_liste_doner(monkeypatch):
    def hata(kind):
        raise OSError("izin yok")

    monkeypatch.setattr(psutil, "net_connections", hata)
    assert _GERCEK_BAGLANTILAR() == []


def test_surec_bilgisi_eslesen_baglantinin_adini_ve_pidini_verir(monkeypatch):
    monkeypatch.setattr(et, "_baglantilar", lambda: [_baglanti("1.2.3.4", 77)])
    monkeypatch.setattr(psutil, "Process", lambda pid: SimpleNamespace(name=lambda: "tarayici.exe", pid=pid))
    assert et.surec_bilgisi_al("1.2.3.4") == ("tarayici.exe", 77)


def test_surec_bilgisi_olmus_sureci_atlar_ve_sonrakini_dener(monkeypatch):
    monkeypatch.setattr(et, "_baglantilar", lambda: [_baglanti("1.2.3.4", 1), _baglanti("1.2.3.4", 2)])

    def surec(pid):
        if pid == 1:
            raise psutil.NoSuchProcess(pid)
        return SimpleNamespace(name=lambda: "ikinci.exe", pid=pid)

    monkeypatch.setattr(psutil, "Process", surec)
    assert et.surec_bilgisi_al("1.2.3.4") == ("ikinci.exe", 2)


def test_surec_bilgisi_eslesme_yoksa_bilinmeyen_kaynak(monkeypatch):
    monkeypatch.setattr(et, "_baglantilar", lambda: [_baglanti("9.9.9.9", 5), _baglanti("1.2.3.4", None)])
    assert et.surec_bilgisi_al("1.2.3.4") == ("Bilinmeyen Kaynak", None)


def test_canli_gorev_yoneticisi_yalniz_kurulu_ve_tekil_pidleri_yayar(monkeypatch):
    monkeypatch.setattr(et, "_baglantilar", lambda: [
        _baglanti("1.1.1.1", 10),
        _baglanti("2.2.2.2", 10),            # ayni pid ikinci kez
        _baglanti("3.3.3.3", 11, "LISTEN"),  # kurulu degil
        _baglanti(None, 12),                 # uzak adres yok
        _baglanti("4.4.4.4", 13),            # surec kapanmis
    ])

    def surec(pid):
        if pid == 13:
            raise psutil.NoSuchProcess(pid)
        return SimpleNamespace(name=lambda: f"uyg{pid}.exe", pid=pid)

    monkeypatch.setattr(psutil, "Process", surec)
    yayinlar = []
    monkeypatch.setattr(et.socketio, "emit", lambda olay, veri=None, **_k: yayinlar.append((olay, veri)))

    def uyku(_s):
        raise _Durdur

    monkeypatch.setattr(et.time, "sleep", uyku)
    with pytest.raises(_Durdur):
        et.canli_gorev_yoneticisi()

    assert yayinlar == [("aktif_uygulamalar", [
        {"ad": "uyg10.exe", "pid": 10, "ip": "1.1.1.1"},
        {"ad": "uyg12.exe", "pid": 12, "ip": "Bilinmiyor"},
    ])]
    assert et._aktif_pidler == {10, 12}


def test_anahtar_kaydi_basarisizsa_hata_bildirilir_ve_anahtar_degismez(monkeypatch):
    yayinlar, anahtarlar = [], []
    monkeypatch.setattr(et.socketio, "emit", lambda olay, veri=None, **_k: yayinlar.append((olay, veri)))
    monkeypatch.setattr(et.egitici_motor, "guncelle_api_key", lambda k: anahtarlar.append(k))

    def bozuk(_deger):
        raise GizliHata("sifrelenemedi")

    monkeypatch.setattr(et, "sifrele", bozuk)
    et.gemini_key_guncelle_al.__wrapped__({"api_key": "AIzaSy-test"})

    assert anahtarlar == []  # sifrelenemeyen anahtar belleğe de alinmaz
    assert yayinlar[0][0] == "islem_bildirimi" and yayinlar[0][1]["durum"] == "hata"
