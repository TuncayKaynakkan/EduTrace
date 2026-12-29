"""saldiri_bilgisi.normallestir, defender_sonuclari.tekille ve yol/etiket yardimcilari."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import defender_sonuclari as ds  # noqa: E402
import saldiri_bilgisi as sb  # noqa: E402


@pytest.mark.parametrize("girdi, beklenen", [
    ("Gizli Ağ Taraması", "gizli ag taramasi"),
    ("gizli ag taramasi", "gizli ag taramasi"),
    ("ÇÖZÜM ŞİMDİ", "cozum simdi"),
    ("ığüşöç", "igusoc"),
    ("", ""),
    ("NMAP Stealth", "nmap stealth"),
])
def test_normallestir_turkce_harfleri_ascii_yapar(girdi, beklenen):
    assert sb.normallestir(girdi) == beklenen


def _t(zaman="2026-12-13T10:00:00.123Z", tehdit="Virus:X", yol="C:\\a.exe", islem=False, kayit=1):
    return ds.DefenderTespiti(kayit, zaman, tehdit, yol, "Severe", "", islem)


def test_tekille_ayni_saniye_tehdit_ve_yol_tek_satir_olur():
    sonuc = ds.tekille([_t(kayit=1), _t(kayit=2, zaman="2026-12-13T10:00:00.999Z")])
    assert len(sonuc) == 1
    assert sonuc[0].kayit_no == 1


def test_tekille_islem_olayi_varsa_satir_islem_yapildi_olur():
    sonuc = ds.tekille([_t(kayit=1), _t(kayit=2, islem=True)])
    assert len(sonuc) == 1
    assert sonuc[0].islem_yapildi is True
    assert sonuc[0].kayit_no == 1


def test_tekille_islem_yapildi_sonradan_geri_alinmaz():
    sonuc = ds.tekille([_t(kayit=1, islem=True), _t(kayit=2)])
    assert [t.islem_yapildi for t in sonuc] == [True]


def test_tekille_farkli_saniye_tehdit_veya_yol_ayri_kalir_sirayi_korur():
    liste = [
        _t(kayit=1),
        _t(kayit=2, zaman="2026-12-13T10:00:01.000Z"),
        _t(kayit=3, tehdit="Virus:Y"),
        _t(kayit=4, yol="C:\\b.exe"),
    ]
    assert [t.kayit_no for t in ds.tekille(liste)] == [1, 2, 3, 4]


def test_tekille_bos_liste_bos_doner():
    assert ds.tekille([]) == []


def test_yol_temizle_defender_onekini_atar():
    assert ds._yol_temizle("file:_C:\\x\\y.exe") == "C:\\x\\y.exe"
    assert ds._yol_temizle("  FILE:_C:\\x  ") == "C:\\x"
    assert ds._yol_temizle("C:\\duz.exe") == "C:\\duz.exe"


def test_yol_temizle_uzun_yolu_keser():
    assert len(ds._yol_temizle("a" * (ds.MAKS_METIN + 100))) == ds.MAKS_METIN


def test_yerel_xml_ad_alanini_atar():
    assert ds._yerel("{http://ns/x}EventID") == "EventID"
    assert ds._yerel("EventID") == "EventID"
