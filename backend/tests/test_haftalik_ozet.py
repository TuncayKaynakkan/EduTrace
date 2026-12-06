"""Weekly summary: counts, comparison with the week before, and the simulation exclusion."""

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from haftalik_ozet import ozet_metni, ozet_olustur  # noqa: E402

GUN = 24 * 3600
# Noon, so a few hours either way stays on the same calendar day
SIMDI = time.mktime((2026, 12, 6, 12, 0, 0, 0, 0, -1))


def uyari(gun_once, ip="198.51.100.7", tur="Port Taramasi", engellendi=True, kaynak="imza"):
    return {
        "zaman": SIMDI - gun_once * GUN,
        "ip": ip,
        "saldiri_turu": tur,
        "kaynak": kaynak,
        "aciklama": "",
        "islem": "",
        "engellendi": engellendi,
    }


def test_sayilar_ve_en_cok_gelenler():
    veri = (
        [uyari(0.1)] * 5
        + [uyari(2, ip="203.0.113.9", tur="SYN Flood", engellendi=False)] * 2
        + [uyari(6.2, ip="203.0.113.10", tur="SYN Flood")]
    )
    o = ozet_olustur(veri, SIMDI)
    assert (o["toplam"], o["engellenen"], o["adres_sayisi"], o["engellenen_adres_sayisi"]) == (8, 6, 3, 2)
    assert o["adresler"][0] == {"ip": "198.51.100.7", "adet": 5, "engellendi": True}
    assert o["adresler"][1]["engellendi"] is False
    assert [t["tur"] for t in o["turler"]] == ["Port Taramasi", "SYN Flood"]
    assert o["turler"][1]["adet"] == 3


def test_gunluk_dagilim_yedi_gun_ve_bugun_son():
    o = ozet_olustur([uyari(0.1), uyari(0.2), uyari(1.1), uyari(6.1)], SIMDI)
    assert len(o["gunluk"]) == 7
    assert [g["adet"] for g in o["gunluk"]] == [1, 0, 0, 0, 0, 1, 2]
    assert o["gunluk"][-1]["tarih"] == "2026-12-06"
    assert sum(g["adet"] for g in o["gunluk"]) == o["toplam"]


def test_yedi_gunden_eski_alarm_bu_haftaya_girmez_ama_oncekine_girer():
    o = ozet_olustur([uyari(0.1), uyari(7.1), uyari(10), uyari(13.4), uyari(14.1)], SIMDI)
    assert o["toplam"] == 1
    assert o["onceki_toplam"] == 3


def test_simulasyon_sayilmaz():
    o = ozet_olustur([uyari(0.1, kaynak="Simulasyon", ip="203.0.113.42"), uyari(0.1)], SIMDI)
    assert o["toplam"] == 1 and o["adresler"][0]["ip"] == "198.51.100.7"


def test_bos_hafta():
    o = ozet_olustur([], SIMDI)
    assert o["toplam"] == 0 and o["adresler"] == [] and o["turler"] == []
    assert ozet_metni(o) == "Bu hafta hic alarm olmadi."
    assert ozet_metni(o, "en") == "No alerts this week."


def test_metin_degisimi_gosterir():
    veri = [uyari(0.1)] * 14 + [uyari(8)] * 10
    o = ozet_olustur(veri, SIMDI)
    assert "Bu hafta 14 alarm, 14 tanesi engellendi" in ozet_metni(o)
    assert "%40 fazla" in ozet_metni(o)
    assert "40% more than last week" in ozet_metni(o, "en")
    assert "%" not in ozet_metni(ozet_olustur([uyari(0.1)], SIMDI))  # no week before, no comparison
