"""gizli.py sarmalama mantigi: DPAPI cagrilari taklit edilerek her platformda calisir."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import gizli  # noqa: E402


@pytest.fixture
def sahte_dpapi(monkeypatch):
    # Gercek sifreleme degil: yalnizca sarmalama/onek/base64 mantigini sinar
    monkeypatch.setattr(gizli, "_koru", lambda veri: b"X" + veri[::-1])
    monkeypatch.setattr(gizli, "_coz", lambda veri: veri[1:][::-1])


def test_sifrele_onek_ekler_ve_duz_metin_saklamaz(sahte_dpapi):
    sifreli = gizli.sifrele("AIzaSy-gizli-çğış")
    assert gizli.sifreli_mi(sifreli)
    assert "AIza" not in sifreli
    assert gizli.coz(sifreli) == "AIzaSy-gizli-çğış"


def test_bos_deger_bos_kalir(sahte_dpapi):
    assert gizli.sifrele("") == ""
    assert gizli.coz("") == ""
    assert gizli.coz(None) == ""


def test_eski_duz_metin_aynen_doner():
    assert gizli.coz("duz-anahtar") == "duz-anahtar"


def test_sifreli_mi_yalnizca_onekli_metni_taniyor():
    assert gizli.sifreli_mi(gizli.ONEK + "AAAA")
    assert not gizli.sifreli_mi("duz")
    assert not gizli.sifreli_mi(None)
    assert not gizli.sifreli_mi(123)


def test_bozuk_base64_gizli_hata_verir(sahte_dpapi):
    with pytest.raises(gizli.GizliHata):
        gizli.coz(gizli.ONEK + "!!!bozuk!!!")


def test_cozulen_veri_utf8_degilse_gizli_hata_verir(monkeypatch):
    monkeypatch.setattr(gizli, "_coz", lambda veri: b"\xff\xfe\xfa")
    with pytest.raises(gizli.GizliHata):
        gizli.coz(gizli.ONEK + "AAAA")
