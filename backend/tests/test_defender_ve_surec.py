"""Defender log reader and the process matcher (no real event log, no real processes)."""

import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import defender_sonuclari as ds  # noqa: E402
import surec_eslestirme as se  # noqa: E402

NS = "http://schemas.microsoft.com/win/2004/08/events/event"


def _olay(kimlik=1116, kayit=10, tehdit="Virus:DOS/EICAR_Test_File", yol="file:_C:\\Users\\x\\test.exe"):
    return (
        f'<Event xmlns="{NS}"><System><EventID>{kimlik}</EventID>'
        f'<TimeCreated SystemTime="2026-12-13T10:00:00.123Z"/><EventRecordID>{kayit}</EventRecordID></System>'
        f'<EventData><Data Name="Threat Name">{tehdit}</Data><Data Name="Path">{yol}</Data>'
        '<Data Name="Severity Name">Severe</Data><Data Name="Process Name">C:\\Windows\\explorer.exe</Data>'
        "</EventData></Event>"
    )


def test_defender_olayi_ayristirilir():
    r = ds.ayristir(_olay() + _olay(kimlik=1117, kayit=11))
    assert [x.kayit_no for x in r] == [10, 11]
    assert r[0].tehdit == "Virus:DOS/EICAR_Test_File" and r[0].yol == "C:\\Users\\x\\test.exe"
    assert r[0].siddet == "Severe" and r[0].islem_yapildi is False and r[1].islem_yapildi is True
    assert r[0].zaman.startswith("2026-12-13")


def test_ayni_saniyedeki_tekrar_kayitlar_teke_iner():
    xml = _olay(kayit=12) + _olay(kayit=11) + _olay(kimlik=1117, kayit=10)
    r = ds.son_tespitler(lambda k: xml, windows_mu=True)
    assert len(r) == 1 and r[0].kayit_no == 12 and r[0].islem_yapildi is True


def test_farkli_tehdit_veya_yol_ayri_kalir():
    xml = _olay(kayit=3) + _olay(kayit=2, tehdit="Trojan:Win32/X") + _olay(kayit=1, yol="file:_C:\\baska.exe")
    assert [x.kayit_no for x in ds.son_tespitler(lambda k: xml, windows_mu=True)] == [3, 2, 1]


def test_ilgisiz_olay_ve_bozuk_xml_bos_doner():
    assert ds.ayristir(_olay(kimlik=1000)) == []
    assert ds.ayristir(_olay(tehdit="")) == []
    assert ds.ayristir("<bozuk") == []
    assert ds.ayristir("") == []


def test_windows_disinda_hicbir_komut_calismaz():
    cagrilar = []
    assert ds.son_tespitler(lambda k: cagrilar.append(k) or "", windows_mu=False) == []
    assert cagrilar == []


def test_komut_salt_okunur_sorgudur():
    komutlar = []
    ds.son_tespitler(lambda k: komutlar.append(k) or "", windows_mu=True)
    assert komutlar[0][:3] == ["wevtutil", "qe", ds.KAYIT_ADI] and "/f:xml" in komutlar[0]


def test_arac_hatasi_bos_liste_verir():
    def patla(k):
        raise subprocess.TimeoutExpired(k, 1)

    assert ds.son_tespitler(patla, windows_mu=True) == []
    assert ds.son_tespitler(lambda k: (_ for _ in ()).throw(FileNotFoundError()), windows_mu=True) == []


def test_internet_adresi_ayrimi():
    assert se.internet_adresi_mi("8.8.8.8") and se.internet_adresi_mi("2001:4860:4860::8888")
    for ip in ("192.168.1.5", "10.0.0.1", "127.0.0.1", "169.254.1.1", "::1", "yok"):
        assert not se.internet_adresi_mi(ip)


def _eslestirici(surecler, hashler=None):
    hashler = hashler or {}
    return se.SurecEslestirici(lambda: surecler, lambda yol: hashler.get(yol))


def test_ayni_yoldaki_surec_eslesir(tmp_path):
    exe = tmp_path / "kotu.exe"
    exe.write_bytes(b"x")
    e = _eslestirici([(7, "kotu.exe", str(exe), ["203.0.113.9"])], {str(exe): "ab" * 32})
    r = e.tara([str(exe)], [])
    assert len(r) == 1 and (r[0].pid, r[0].neden, r[0].uzak_adresler) == (7, "ayni_yol", ("203.0.113.9",))
    assert r[0].sozluk()["uzak_adresler"] == ["203.0.113.9"]


def test_baska_adla_kopyalanan_ayni_hash_eslesir(tmp_path):
    kopya = tmp_path / "temiz-gorunen.exe"
    kopya.write_bytes(b"x")
    e = _eslestirici([(8, "t.exe", str(kopya), ["203.0.113.9"])], {str(kopya): "cd" * 32})
    r = e.tara([], ["CD" * 32])
    assert len(r) == 1 and r[0].neden == "ayni_hash"


def test_eslesmeyen_surec_ve_bos_liste(tmp_path):
    exe = tmp_path / "a.exe"
    exe.write_bytes(b"x")
    e = _eslestirici([(1, "a.exe", str(exe), ["203.0.113.9"])], {str(exe): "ee" * 32})
    assert e.tara([str(tmp_path / "baska.exe")], ["ff" * 32]) == []
    assert e.tara([], []) == []


def test_windows_klasorundeki_exe_hashlenmez():
    hashlenen = []
    e = se.SurecEslestirici(
        lambda: [(4, "svchost.exe", "C:\\Windows\\System32\\svchost.exe", ["203.0.113.9"])],
        lambda yol: hashlenen.append(yol) or "aa" * 32,
    )
    assert e.tara([], ["aa" * 32]) == [] and hashlenen == []


def test_hash_onbellegi_ayni_dosyayi_tekrar_hashlemez(tmp_path):
    exe = tmp_path / "a.exe"
    exe.write_bytes(b"x")
    hashlenen = []
    e = se.SurecEslestirici(
        lambda: [(1, "a.exe", str(exe), ["203.0.113.9"])],
        lambda yol: hashlenen.append(yol) or "aa" * 32,
    )
    e.tara([], ["aa" * 32])
    e.tara([], ["aa" * 32])
    assert len(hashlenen) == 1
    exe.write_bytes(b"degisti!")
    e.tara([], ["aa" * 32])
    assert len(hashlenen) == 2


def test_wevtutil_basarisiz_cikis_kodunda_bos_metin_doner(monkeypatch):
    monkeypatch.setattr(
        ds.subprocess, "run",
        lambda *a, **k: subprocess.CompletedProcess(a[0], 1, stdout=b"<Event/>", stderr=b""),
    )
    assert ds._wevtutil(["wevtutil"]) == ""


def test_wevtutil_ciktiyi_boyut_sinirina_keser_ve_shell_kullanmaz(monkeypatch):
    gorulen = {}

    def sahte(komut, **kw):
        gorulen.update(kw)
        return subprocess.CompletedProcess(komut, 0, stdout=b"a" * (ds.MAKS_CIKTI_BAYT + 10), stderr=b"")

    monkeypatch.setattr(ds.subprocess, "run", sahte)
    metin = ds._wevtutil(["wevtutil"])
    assert len(metin) == ds.MAKS_CIKTI_BAYT
    assert gorulen["shell"] is False
    assert gorulen["timeout"] == ds.ZAMAN_ASIMI_SN
