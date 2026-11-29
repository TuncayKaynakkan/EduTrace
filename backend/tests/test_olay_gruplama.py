"""Grouping alerts into incidents."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from olay_gruplama import ARALIK_SN, CIZELGE_SINIRI, olaylari_grupla  # noqa: E402

IP_A = "198.51.100.1"
IP_B = "198.51.100.2"


def _u(ip, zaman, tur="SYN Flood", kaynak="imza", islem="engellendi", engellendi=True):
    return {
        "zaman": zaman,
        "ip": ip,
        "saldiri_turu": tur,
        "kaynak": kaynak,
        "aciklama": "",
        "islem": islem,
        "engellendi": engellendi,
    }


def test_bos_liste_bos_sonuc_verir():
    assert olaylari_grupla([]) == []


def test_ayni_adresin_yakin_alarmlari_tek_olay_olur():
    olaylar = olaylari_grupla([_u(IP_A, 1000), _u(IP_A, 1060), _u(IP_A, 1100)])
    assert len(olaylar) == 1
    o = olaylar[0]
    assert (o["ip"], o["adet"], o["baslangic"], o["bitis"]) == (IP_A, 3, 1000, 1100)


def test_sessizlik_araligini_asan_alarm_yeni_olay_acar():
    olaylar = olaylari_grupla([_u(IP_A, 1000), _u(IP_A, 1000 + ARALIK_SN + 1)])
    assert [o["adet"] for o in olaylar] == [1, 1]


def test_tam_aralik_ayni_olayda_kalir():
    assert len(olaylari_grupla([_u(IP_A, 1000), _u(IP_A, 1000 + ARALIK_SN)])) == 1


def test_farkli_adresler_ayri_olaydir():
    olaylar = olaylari_grupla([_u(IP_A, 1000), _u(IP_B, 1001)])
    assert {o["ip"] for o in olaylar} == {IP_A, IP_B}


def test_olaylar_en_yeniden_eskiye_siralanir():
    olaylar = olaylari_grupla([_u(IP_A, 1000), _u(IP_B, 5000), _u(IP_A, 9000)])
    assert [(o["ip"], o["bitis"]) for o in olaylar] == [(IP_A, 9000), (IP_B, 5000), (IP_A, 1000)]


def test_girdi_siralamasi_sonucu_degistirmez():
    liste = [_u(IP_A, 1100), _u(IP_A, 1000), _u(IP_A, 1060)]
    o = olaylari_grupla(liste)[0]
    assert [u["zaman"] for u in o["zaman_cizelgesi"]] == [1000, 1060, 1100]


def test_turler_sayiya_gore_azalan_siralanir():
    o = olaylari_grupla(
        [_u(IP_A, 1, "Port Taramasi"), _u(IP_A, 2, "SYN Flood"), _u(IP_A, 3, "SYN Flood")]
    )[0]
    assert o["turler"] == [{"tur": "SYN Flood", "adet": 2}, {"tur": "Port Taramasi", "adet": 1}]


def test_kaynaklar_tekrarsiz_ve_sirali():
    o = olaylari_grupla([_u(IP_A, 1, kaynak="ml"), _u(IP_A, 2, kaynak="imza"), _u(IP_A, 3, kaynak="ml")])[0]
    assert o["kaynaklar"] == ["imza", "ml"]


def test_biri_engellendiyse_olay_engellendi_sayilir_son_islem_en_yenidir():
    o = olaylari_grupla(
        [
            _u(IP_A, 1, islem="Izleniyor", engellendi=False),
            _u(IP_A, 2, islem="engellendi", engellendi=True),
            _u(IP_A, 3, islem="Izleniyor", engellendi=False),
        ]
    )[0]
    assert o["engellendi"] is True and o["son_islem"] == "Izleniyor"


def test_hic_engellenmediyse_olay_engellenmedi_sayilir():
    o = olaylari_grupla([_u(IP_A, 1, engellendi=False), _u(IP_A, 2, engellendi=False)])[0]
    assert o["engellendi"] is False


def test_uzun_olayda_cizelge_en_yeni_alarmlarla_kesilir_adet_gercek_kalir():
    n = CIZELGE_SINIRI + 20
    o = olaylari_grupla([_u(IP_A, 1000 + i) for i in range(n)])[0]
    assert o["adet"] == n
    assert len(o["zaman_cizelgesi"]) == CIZELGE_SINIRI
    assert o["zaman_cizelgesi"][-1]["zaman"] == 1000 + n - 1
    assert o["cizelge_kesildi"] is True


def test_kisa_olayda_cizelge_kesilmez():
    assert olaylari_grupla([_u(IP_A, 1)])[0]["cizelge_kesildi"] is False


def test_olay_kimligi_adres_ve_baslangictan_uretilir():
    assert olaylari_grupla([_u(IP_A, 1234.9)])[0]["id"] == f"{IP_A}@1234"


def test_girdi_listesi_degistirilmez():
    liste = [_u(IP_A, 1100), _u(IP_A, 1000)]
    olaylari_grupla(liste)
    assert [u["zaman"] for u in liste] == [1100, 1000]
