"""surec_eslestirme: psutil sarmalayicisi ve ust sinirlar (gercek surec yok, sahte psutil nesneleri)."""

import sys
from pathlib import Path
from types import SimpleNamespace

import psutil

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import surec_eslestirme as se  # noqa: E402


def _baglanti(ip, durum=psutil.CONN_ESTABLISHED):
    return SimpleNamespace(raddr=SimpleNamespace(ip=ip) if ip else (), status=durum)


class _Surec:
    def __init__(self, pid, ad, exe, baglantilar=None, hata=None):
        self.info = {"pid": pid, "name": ad, "exe": exe}
        self._baglantilar = baglantilar or []
        self._hata = hata

    def net_connections(self, kind="inet"):
        if self._hata:
            raise self._hata
        return self._baglantilar


def _sahte(monkeypatch, surecler):
    monkeypatch.setattr(psutil, "process_iter", lambda attrs=None: iter(surecler))


def test_psutil_yalniz_kurulu_internet_baglantilarini_alir(monkeypatch):
    _sahte(monkeypatch, [
        _Surec(1, "a.exe", "C:\\a.exe", [
            _baglanti("8.8.8.8"),
            _baglanti("8.8.8.8"),                              # tekrar tek sayilir
            _baglanti("10.0.0.5"),                                 # ozel adres
            _baglanti("9.9.9.9", psutil.CONN_TIME_WAIT),      # kurulu degil
            _baglanti(None),                                       # uzak adres yok
            _baglanti("1.1.1.1"),
        ]),
    ])
    assert list(se._psutil_surecleri()) == [(1, "a.exe", "C:\\a.exe", ["1.1.1.1", "8.8.8.8"])]


def test_psutil_baglantisiz_ve_yolsuz_surecler_atlanir(monkeypatch):
    _sahte(monkeypatch, [
        _Surec(1, "yerel.exe", "C:\\y.exe", [_baglanti("127.0.0.1")]),
        _Surec(2, "yolsuz", None, [_baglanti("8.8.8.8")]),
        _Surec(3, "ok.exe", "C:\\ok.exe", [_baglanti("8.8.8.8")]),
    ])
    assert [s[0] for s in se._psutil_surecleri()] == [3]


def test_psutil_erisim_hatasi_dongu_kirmaz(monkeypatch):
    _sahte(monkeypatch, [
        _Surec(1, "a", "C:\\a.exe", hata=psutil.AccessDenied(1)),
        _Surec(2, "b", "C:\\b.exe", hata=OSError("gitti")),
        _Surec(3, "c", "C:\\c.exe", [_baglanti("8.8.8.8")]),
    ])
    assert [s[0] for s in se._psutil_surecleri()] == [3]


def test_uzak_adres_ve_ad_sinirlanir(tmp_path):
    exe = tmp_path / "a.exe"
    exe.write_bytes(b"x")
    adresler = [f"203.0.113.{i}" for i in range(1, 30)]
    e = se.SurecEslestirici(lambda: [(1, "x" * 500, str(exe), adresler)], lambda y: "aa" * 32)
    (r,) = e.tara([str(exe)], [])
    assert len(r.uzak_adresler) == se.MAKS_ADRES and len(r.ad) == 100


def test_surec_sayisi_ust_sinirda_durur(tmp_path):
    exe = tmp_path / "a.exe"
    exe.write_bytes(b"x")
    e = se.SurecEslestirici(
        lambda: ((i, "a.exe", str(exe), ["8.8.8.8"]) for i in range(se.MAKS_SUREC + 50)),
        lambda y: "aa" * 32,
    )
    assert len(e.tara([str(exe)], [])) == se.MAKS_SUREC
