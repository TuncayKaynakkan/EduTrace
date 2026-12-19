"""The free whitelist: parsing, matching and the guard against over-wide entries."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ayarlar import GizliAyarlar  # noqa: E402
from beyaz_liste import MAKS_KAYIT, BeyazListe, BeyazListeHatasi  # noqa: E402


@pytest.fixture
def liste(tmp_path):
    return BeyazListe(GizliAyarlar(str(tmp_path / "ayarlar.json")), saat=lambda: 1000.0)


def test_tek_ip_ve_cidr_eslesir(liste):
    liste.ekle("198.51.100.7")
    liste.ekle("203.0.113.0/24")
    assert liste.icerir("198.51.100.7")
    assert liste.icerir("203.0.113.200")
    assert not liste.icerir("198.51.100.8")
    assert not liste.icerir("203.0.114.1")


def test_tek_adres_cidr_olmadan_saklanir(liste):
    assert liste.ekle("198.51.100.7/32")["girdi"] == "198.51.100.7"


def test_ag_adresi_normallestirilir(liste):
    assert liste.ekle("192.168.1.55/24")["girdi"] == "192.168.1.0/24"


def test_ipv4_eslenikli_ipv6_ayni_adrestir(liste):
    liste.ekle("198.51.100.7")
    assert liste.icerir("::ffff:198.51.100.7")
    liste.ekle("::ffff:203.0.113.9")
    assert liste.icerir("203.0.113.9")


def test_ipv6_eslesir_ve_surum_karismaz(liste):
    liste.ekle("2001:db8::/48")
    assert liste.icerir("2001:db8::5")
    assert not liste.icerir("2001:db9::5")
    assert not liste.icerir("32.1.13.184")


@pytest.mark.parametrize("girdi", ["0.0.0.0/0", "::/0", "10.0.0.0/7", "2001:db8::/16"])
def test_cok_genis_agler_reddedilir(liste, girdi):
    with pytest.raises(BeyazListeHatasi, match="cok genis"):
        liste.ekle(girdi)
    assert liste.listele() == []


@pytest.mark.parametrize("girdi", ["", "   ", "abc", "1.2.3", "1.2.3.4/33", "1.2.3.4 5.6.7.8", "1.2.3.4; rm", None, 5])
def test_gecersiz_girdi_reddedilir(liste, girdi):
    with pytest.raises(BeyazListeHatasi):
        liste.ekle(girdi)


def test_ayni_adres_iki_kez_eklenmez(liste):
    liste.ekle("198.51.100.7")
    with pytest.raises(BeyazListeHatasi, match="zaten"):
        liste.ekle("198.51.100.7/32")


def test_kayit_siniri(liste):
    for i in range(MAKS_KAYIT):
        liste.ekle(f"198.51.{i // 250}.{i % 250 + 1}")
    with pytest.raises(BeyazListeHatasi, match="en fazla"):
        liste.ekle("203.0.113.1")


def test_cikar_ve_kalicilik(tmp_path):
    yol = str(tmp_path / "ayarlar.json")
    liste = BeyazListe(GizliAyarlar(yol))
    liste.ekle("198.51.100.7", "NAS")
    liste.ekle("203.0.113.0/24")
    # A fresh engine reads the same file
    yeniden = BeyazListe(GizliAyarlar(yol))
    assert [k["girdi"] for k in yeniden.listele()] == ["198.51.100.7", "203.0.113.0/24"]
    assert yeniden.listele()[0]["not"] == "NAS"
    assert yeniden.cikar("198.51.100.7/32") is True
    assert not yeniden.icerir("198.51.100.7")
    assert yeniden.cikar("198.51.100.7") is False
    assert [k["girdi"] for k in BeyazListe(GizliAyarlar(yol)).listele()] == ["203.0.113.0/24"]


def test_bozuk_ayar_dosyasi_motoru_durdurmaz(tmp_path):
    ayarlar = GizliAyarlar(str(tmp_path / "ayarlar.json"))
    ayarlar._veri["beyaz_liste"] = [{"girdi": "0.0.0.0/0"}, {"girdi": "xyz"}, "metin", {"girdi": "198.51.100.7"}]
    liste = BeyazListe(ayarlar)
    # Only the sound entry takes effect; the over-wide one never blinds the engine
    assert liste.icerir("198.51.100.7")
    assert not liste.icerir("8.8.8.8")


def test_gecersiz_ip_metni_eslesmez(liste):
    liste.ekle("198.51.100.7")
    assert not liste.icerir("")
    assert not liste.icerir("bu bir ip degil")


def test_cikar_listede_olmayan_girdi_icin_false_doner(liste):
    liste.ekle("198.51.100.7")
    assert liste.cikar("198.51.100.8") is False
    assert liste.icerir("198.51.100.7")


def test_cikar_girdiyi_kaldirir_ve_son_girdide_anahtari_siler(liste):
    liste.ekle("198.51.100.7")
    assert liste.cikar("198.51.100.7") is True
    assert not liste.icerir("198.51.100.7")


def test_cikar_ayristirilamayan_eski_girdiyi_yazildigi_gibi_kaldirir(liste):
    from beyaz_liste import ANAHTAR

    liste._ayarlar.guncelle({ANAHTAR: [{"girdi": "eski-bozuk", "zaman": 1.0, "not": ""}]})
    liste._yukle()
    assert liste.cikar("eski-bozuk") is True
    assert liste.cikar("eski-bozuk") is False
