"""Tests for the read-only new-threats reader (no network, no firewall)."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import yeni_tehditler as yt  # noqa: E402

REPO_DOSYASI = Path(__file__).resolve().parent.parent.parent / "data" / "yeni_tehditler.json"


def _kayit(**ek):
    k = {"id": "CVE-2026-1", "urun": "Telnetd", "ozet": "Ozet", "onlem": "Kapat", "siddet": "KRITIK",
         "agdan_gorunen_iz": "Telnet, TCP 23", "dogrulama": "dogrulandi"}
    k.update(ek)
    return k


def _yaz(tmp_path, icerik):
    yol = tmp_path / "y.json"
    yol.write_text(icerik if isinstance(icerik, str) else json.dumps(icerik), encoding="utf-8")
    return str(yol)


def test_izden_portlar():
    assert yt.izden_portlar("Telnet, TCP 23") == {23}
    assert yt.izden_portlar("HTTPS üzerinden OWA; port kaynaklarda belirtilmiyor") == {443}
    assert yt.izden_portlar("UDP/161 ve port 99999") == {161}
    assert yt.izden_portlar("Parçalanmış IPv6 trafiği; belirli bir port yok") == frozenset()


def test_eslesme_en_fazla_orta_uyari_uretir():
    k = yt.kayit_ayristir(_kayit())
    assert k is not None
    a = yt.uyarilar([k], [22, 23, 8080])
    assert len(a) == 1
    assert a[0].severity == "ORTA" and a[0].target_ports == [23] and a[0].packet_count == 0
    assert a[0].attack_type == "BILGI: CVE-2026-1"


def test_dusuk_siddet_yukseltilmez():
    k = yt.kayit_ayristir(_kayit(siddet="DUSUK"))
    assert yt.uyarilar([k], [23])[0].severity == "DUSUK"


def test_eslesmeyen_port_uyari_uretmez():
    assert yt.uyarilar([yt.kayit_ayristir(_kayit())], [80, 443]) == []


def test_dogrulanmamis_ve_bozuk_kayitlar_atlanir():
    assert yt.kayit_ayristir(_kayit(dogrulama="dogrulanmadi")) is None
    assert yt.kayit_ayristir(_kayit(id="../x; rm")) is None
    assert yt.kayit_ayristir(_kayit(agdan_gorunen_iz="port yok")) is None
    assert yt.kayit_ayristir("metin") is None
    assert yt.kayit_ayristir(_kayit(siddet="???")).siddet == "DUSUK"


def test_bozuk_veya_bos_dosya_cokertmez(tmp_path):
    assert yt.yukle(str(tmp_path / "yok.json")) == []
    for icerik in ("", "{bozuk", "[]", "null", '{"kayitlar": 5}', '{"kayitlar": [1, null, {}]}'):
        assert yt.yukle(_yaz(tmp_path, icerik)) == []


def test_asiri_buyuk_dosya_yok_sayilir(tmp_path):
    buyuk = '{"kayitlar": [], "x": "' + "a" * (yt.MAKS_BAYT + 10) + '"}'
    assert yt.yukle(_yaz(tmp_path, buyuk)) == []


def test_yukle_gecerli_kayitlari_alir(tmp_path):
    yol = _yaz(tmp_path, {"kayitlar": [_kayit(), _kayit(id="CVE-2", dogrulama="dogrulanmadi"), 7]})
    assert [k.kimlik for k in yt.yukle(yol)] == ["CVE-2026-1"]


def test_gercek_veri_dosyasi_okunur_ve_orta_ustu_uyari_yok():
    kayitlar = yt.yukle(str(REPO_DOSYASI))
    tum = yt.uyarilar(kayitlar, range(1, 65536))
    assert all(a.severity in ("DUSUK", "ORTA") for a in tum)


def test_gecersiz_port_numaralari_yok_sayilir():
    assert yt.izden_portlar("TCP 0, UDP 65536, port 99999") == frozenset()
    assert yt.izden_portlar("TCP 65535 ve UDP/161") == frozenset({65535, 161})


def test_uyari_aciklamasi_ve_metinler_sinirlanir():
    uzun = "a" * (yt.MAKS_METIN * 3)
    k = yt.kayit_ayristir(_kayit(ozet=uzun, onlem=uzun))
    assert len(k.ozet) == yt.MAKS_METIN
    [uyari] = yt.uyarilar([k], [23])
    assert len(uyari.description) <= yt.MAKS_METIN
    assert uyari.packet_count == 0 and uyari.target_ports == [23]


def test_kayit_sayisi_sinirlanir(tmp_path):
    kayitlar = [_kayit(id=f"CVE-{i}") for i in range(yt.MAKS_KAYIT + 50)]
    assert len(yt.yukle(_yaz(tmp_path, {"kayitlar": kayitlar}))) == yt.MAKS_KAYIT


def test_metin_olmayan_alanlar_coker_degil_bos_olur():
    k = yt.kayit_ayristir(_kayit(urun=5, ozet=None, onlem=["x"]))
    assert (k.urun, k.ozet, k.onlem) == ("", "", "")
