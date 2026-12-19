"""GizliAyarlar: kalici, kismi guncellenen JSON ayarlari."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ayarlar import GizliAyarlar, gizli_dosya_yaz  # noqa: E402


def test_dosya_yoksa_bos_baslar(tmp_path):
    ayar = GizliAyarlar(str(tmp_path / "yok.json"))
    assert ayar.hepsi() == {}
    assert ayar.al("x", 5) == 5


def test_bozuk_veya_liste_dosyada_cokmez(tmp_path):
    bozuk = tmp_path / "bozuk.json"
    bozuk.write_text("{kirik", encoding="utf-8")
    assert GizliAyarlar(str(bozuk)).hepsi() == {}
    liste = tmp_path / "liste.json"
    liste.write_text("[1, 2]", encoding="utf-8")
    assert GizliAyarlar(str(liste)).hepsi() == {}


def test_guncelle_birlestirir_ve_none_siler(tmp_path):
    yol = str(tmp_path / "a.json")
    ayar = GizliAyarlar(yol)
    ayar.guncelle({"a": 1, "b": "ç"})
    ayar.guncelle({"a": 2, "b": None})
    assert ayar.hepsi() == {"a": 2}
    # kalicilik: yeni ornek ayni veriyi okur
    assert GizliAyarlar(yol).hepsi() == {"a": 2}


def test_hepsi_kopya_dondurur(tmp_path):
    ayar = GizliAyarlar(str(tmp_path / "a.json"))
    ayar.guncelle({"a": 1})
    ayar.hepsi()["a"] = 99
    assert ayar.al("a") == 1


def test_gizli_dosya_yaz_gecici_dosya_birakmaz(tmp_path):
    yol = str(tmp_path / "alt" / "g.json")
    # onceki yarim kalmis gecici dosya varsa temizlenir
    os.makedirs(os.path.dirname(yol))
    with open(yol + ".tmp", "w") as f:
        f.write("eski")
    gizli_dosya_yaz(yol, "{}")
    assert open(yol, encoding="utf-8").read() == "{}"
    assert not os.path.exists(yol + ".tmp")


def test_gizli_dosya_yaz_windows_icacls_ile_kilitler(tmp_path, monkeypatch):
    import ayarlar

    cagrilar = []

    class Sonuc:
        returncode = 0
        stdout = stderr = b""

    monkeypatch.setattr(ayarlar.sys, "platform", "win32")
    monkeypatch.setattr(ayarlar.subprocess, "run", lambda komut, **kw: cagrilar.append((komut, kw)) or Sonuc())
    yol = str(tmp_path / "w.json")
    gizli_dosya_yaz(yol, "{}")
    komut, kw = cagrilar[0]
    assert komut[0] == "icacls" and "/inheritance:r" in komut
    # yalniz Administrators ve SYSTEM; kabuk yok
    assert "*S-1-5-32-544:F" in komut and "*S-1-5-18:F" in komut and kw["shell"] is False
    assert open(yol, encoding="utf-8").read() == "{}"


def test_gizli_dosya_yaz_icacls_basarisizsa_hata_verir_ve_dosya_birakmaz(tmp_path, monkeypatch):
    import ayarlar
    import pytest

    class Sonuc:
        returncode = 5
        stdout = b"erisim reddedildi"
        stderr = b""

    monkeypatch.setattr(ayarlar.sys, "platform", "win32")
    monkeypatch.setattr(ayarlar.subprocess, "run", lambda komut, **kw: Sonuc())
    yol = str(tmp_path / "w.json")
    with pytest.raises(OSError):
        gizli_dosya_yaz(yol, "{}")
    # izinleri kilitlenemeyen dosyaya gizli veri yazilmaz
    assert not os.path.exists(yol) and not os.path.exists(yol + ".tmp")
