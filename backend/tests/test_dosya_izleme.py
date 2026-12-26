"""Tests for the file watcher and local hash check (no real watching, no network)."""

import sys
from hashlib import sha256
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import dosya_izleme as di  # noqa: E402

# The EICAR test string is built from pieces so this source file is not flagged by antivirus
EICAR = (
    "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" + "!$H+H*"
).encode("ascii")


def _izleyici(tmp_path, hashler=None, uyarilar=None, **kw):
    uyarilar = [] if uyarilar is None else uyarilar
    iz = di.DosyaIzleyici(hashler or di.ZararliHashler(), uyarilar.append, bekle=lambda s: None, **kw)
    return iz, uyarilar


def test_eicar_karmasi_bilinen_hash_ile_ayni():
    assert sha256(EICAR).hexdigest() == di.EICAR_SHA256
    assert len(EICAR) == 68


def test_uzanti_filtresi():
    assert di.izlenen_dosya_mi(r"C:\Users\a\Downloads\Kurulum.EXE")
    assert di.izlenen_dosya_mi("/x/fatura.docm")
    assert di.izlenen_dosya_mi("/x/a.7z")
    assert not di.izlenen_dosya_mi("/x/foto.jpg")
    assert not di.izlenen_dosya_mi("/x/notlar.txt")
    assert not di.izlenen_dosya_mi("/x/uzantisiz")


def test_haric_klasorler():
    assert di.haric_mi("C:\\Windows\\System32\\a.dll")
    assert di.haric_mi("C:\\Program Files\\App\\a.exe")
    assert di.haric_mi("C:\\Users\\a\\proje\\node_modules\\b\\x.js")
    assert di.haric_mi("C:\\Users\\a\\proje\\.git\\hooks\\x.js")
    assert not di.haric_mi("C:\\Users\\a\\Downloads\\a.exe")
    assert not di.haric_mi("C:\\Users\\a\\AppData\\Local\\Temp\\a.exe")


def test_cikarilabilir_surucude_windows_klasoru_haric_degil():
    assert not di.haric_mi("E:\\windows\\a.exe", cikarilabilir=True)
    assert di.haric_mi("E:\\$RECYCLE.BIN\\a.exe", cikarilabilir=True)


def test_kendi_veri_klasoru_haric(tmp_path):
    karantina = tmp_path / "EduTrace" / "karantina"
    karantina.mkdir(parents=True)
    f = karantina / "a.exe"
    f.write_bytes(b"x")
    assert di.haric_mi(str(f), [str(tmp_path / "EduTrace")])
    assert not di.haric_mi(str(tmp_path / "baska.exe"), [str(tmp_path / "EduTrace")])


def test_sha256_dosya_ve_boyut_siniri(tmp_path):
    f = tmp_path / "a.exe"
    f.write_bytes(b"merhaba")
    assert di.sha256_dosya(str(f)) == sha256(b"merhaba").hexdigest()
    assert di.sha256_dosya(str(f), maks_bayt=3) is None
    assert di.sha256_dosya(str(tmp_path / "yok.exe")) is None


def test_liste_yukleme_ve_bozuk_dosya(tmp_path):
    h1, h2 = "a" * 64, "B" * 64
    liste = tmp_path / "liste.txt"
    liste.write_text(f"# yorum\n\n{h1}\n\"x\",\"{h2}\",\"ad.exe\"\nkisa123\n", encoding="utf-8")
    z = di.ZararliHashler()
    # EICAR is always known, so 3 entries
    assert z.yukle([str(liste), str(tmp_path / "yok.txt")]) == 3
    assert z.bul(h1) and z.bul(h2.lower()) and z.bul("c" * 64) is None
    assert z.bul(di.EICAR_SHA256) == di.EICAR_ADI


def test_eicar_uyari_uretir(tmp_path):
    f = tmp_path / "test.exe"
    f.write_bytes(EICAR)
    iz, uyarilar = _izleyici(tmp_path)
    u = iz.kontrol_et(str(f), "surucu")
    assert u is not None and uyarilar == [u]
    assert u.tespit == di.EICAR_ADI and u.kaynak == "surucu" and u.ad == "test.exe"
    assert u.sha256 == di.EICAR_SHA256
    assert iz.taranan == 1


def test_temiz_dosya_uyari_uretmez_ama_sayilir(tmp_path):
    f = tmp_path / "temiz.exe"
    f.write_bytes(b"zararsiz")
    iz, uyarilar = _izleyici(tmp_path)
    assert iz.kontrol_et(str(f)) is None
    assert uyarilar == [] and iz.taranan == 1


def test_dosyaya_dokunulmaz(tmp_path):
    f = tmp_path / "test.exe"
    f.write_bytes(EICAR)
    iz, _ = _izleyici(tmp_path)
    iz.kontrol_et(str(f))
    assert f.read_bytes() == EICAR


def test_ayni_dosya_kisa_surede_tekrar_bakilmaz(tmp_path):
    f = tmp_path / "test.exe"
    f.write_bytes(EICAR)
    simdi = [1000.0]
    uyarilar = []
    iz = di.DosyaIzleyici(di.ZararliHashler(), uyarilar.append, saat=lambda: simdi[0], bekle=lambda s: None)
    assert iz.kontrol_et(str(f)) is not None
    assert iz.kontrol_et(str(f)) is None
    simdi[0] += di.TEKRAR_BEKLEME_SN + 1
    assert iz.kontrol_et(str(f)) is not None
    assert len(uyarilar) == 2


def test_buyuyen_dosya_beklenir_ve_vazgecilir(tmp_path, monkeypatch):
    f = tmp_path / "indiriliyor.exe"
    f.write_bytes(b"a")
    boyutlar = iter(range(1, 1000))
    monkeypatch.setattr(di.os.path, "getsize", lambda yol: next(boyutlar))
    iz, uyarilar = _izleyici(tmp_path)
    assert iz.kontrol_et(str(f)) is None
    assert uyarilar == [] and iz.taranan == 0


def test_dosya_kaybolursa_sessiz_gecilir(tmp_path):
    iz, uyarilar = _izleyici(tmp_path)
    assert iz.kontrol_et(str(tmp_path / "yok.exe")) is None
    assert uyarilar == []


def test_kapaliyken_hicbir_dosya_kuyruga_alinmaz(tmp_path):
    iz, _ = _izleyici(tmp_path)
    assert iz.calisiyor is False
    assert iz.dosya_goruldu(str(tmp_path / "a.exe")) is False


def test_acikken_yalniz_izlenen_ve_haric_olmayanlar_kuyruga_girer(tmp_path):
    iz, _ = _izleyici(tmp_path, haric_yollar=[str(tmp_path / "karantina")])
    iz._calisiyor.set()  # queue only: no worker, so nothing is consumed
    assert iz.dosya_goruldu(str(tmp_path / "a.exe"))
    assert not iz.dosya_goruldu(str(tmp_path / "foto.jpg"))
    assert not iz.dosya_goruldu(str(tmp_path / "karantina" / "b.exe"))
    assert iz._kuyruk.qsize() == 1


def test_dolu_kuyruk_donmaz_dosyayi_birakir(tmp_path, monkeypatch):
    monkeypatch.setattr(di, "KUYRUK_BOYUTU", 2)
    iz, _ = _izleyici(tmp_path)
    iz._calisiyor.set()
    sonuclar = [iz.dosya_goruldu(str(tmp_path / f"{i}.exe")) for i in range(4)]
    assert sonuclar.count(True) == 2


def test_surucu_tarama_sinirli_ve_haric_klasorleri_atlar(tmp_path, monkeypatch):
    monkeypatch.setattr(di, "MAKS_ILK_TARAMA", 3)
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.exe").write_bytes(b"1")
    for i in range(6):
        (tmp_path / f"{i}.exe").write_bytes(b"1")
    iz, _ = _izleyici(tmp_path)
    iz._calisiyor.set()
    assert iz.surucu_tara(str(tmp_path)) == 3
    kuyruktakiler = [iz._kuyruk.get_nowait()[0] for _ in range(3)]
    assert all("node_modules" not in k for k in kuyruktakiler)


def test_uyari_geri_cagrisi_patlarsa_izleme_surer(tmp_path):
    f = tmp_path / "test.exe"
    f.write_bytes(EICAR)

    def patla(u):
        raise RuntimeError("dinleyici bozuk")

    iz = di.DosyaIzleyici(di.ZararliHashler(), patla, bekle=lambda s: None)
    assert iz.kontrol_et(str(f)) is not None


def test_baslat_durdur_isci_calisir_ve_kapanir(tmp_path):
    f = tmp_path / "test.exe"
    f.write_bytes(EICAR)
    uyarilar = []
    iz = di.DosyaIzleyici(di.ZararliHashler(), uyarilar.append, bekle=lambda s: None)
    iz.baslat()
    try:
        assert iz.dosya_goruldu(str(f))
        for _ in range(100):
            if uyarilar:
                break
            di.time.sleep(0.05)
        assert len(uyarilar) == 1
    finally:
        iz.durdur()
    assert iz.calisiyor is False


class SahteKaynak:
    def __init__(self):
        self.basladi = self.durdu = False

    def baslat(self, izleyici):
        self.basladi = True

    def durdur(self):
        self.durdu = True


def test_kaynak_baslatilir_ve_durdurulur(tmp_path):
    iz, _ = _izleyici(tmp_path)
    k = SahteKaynak()
    iz.baslat(k)
    assert k.basladi
    iz.durdur()
    assert k.durdu and iz.kaynak is None


@pytest.mark.skipif(not di.watchdog_var_mi(), reason="watchdog not installed")
def test_watchdog_kaynagi_yeni_dosyayi_yakalar(tmp_path):
    f_uyarilar = []
    iz = di.DosyaIzleyici(di.ZararliHashler(), f_uyarilar.append, bekle=lambda s: None)
    kaynak = di.WatchdogKaynagi(lambda: ([str(tmp_path)], []))
    iz.baslat(kaynak)
    try:
        di.time.sleep(0.5)
        (tmp_path / "yeni.exe").write_bytes(EICAR)
        for _ in range(100):
            if f_uyarilar:
                break
            di.time.sleep(0.1)
    finally:
        iz.durdur()
    assert [u.ad for u in f_uyarilar] == ["yeni.exe"]


@pytest.mark.skipif(not di.watchdog_var_mi(), reason="watchdog not installed")
def test_takilan_surucu_taranir(tmp_path):
    usb = tmp_path / "usb"
    usb.mkdir()
    (usb / "eski.exe").write_bytes(EICAR)
    durum = {"suruculer": ([], [])}
    f_uyarilar = []
    iz = di.DosyaIzleyici(di.ZararliHashler(), f_uyarilar.append, bekle=lambda s: None)
    kaynak = di.WatchdogKaynagi(lambda: durum["suruculer"])
    di.SURUCU_KONTROL_SN, eski = 0.1, di.SURUCU_KONTROL_SN
    iz.baslat(kaynak)
    try:
        durum["suruculer"] = ([], [str(usb)])  # the stick is plugged in
        for _ in range(100):
            if f_uyarilar:
                break
            di.time.sleep(0.1)
    finally:
        iz.durdur()
        di.SURUCU_KONTROL_SN = eski
    assert [(u.ad, u.kaynak) for u in f_uyarilar] == [("eski.exe", "surucu")]


def test_surucu_listesi_sabit_ve_cikarilabilir_ayirir(tmp_path, monkeypatch):
    import types

    sabit = tmp_path / "C"
    usb = tmp_path / "E"
    cd = tmp_path / "D"
    for k in (sabit, usb, cd):
        k.mkdir()

    def parca(yol, opts):
        return types.SimpleNamespace(mountpoint=str(yol), opts=opts)

    parcalar = [
        parca(sabit, "rw,fixed"),
        parca(usb, "rw,removable"),
        parca(cd, "ro,cdrom"),
        parca(tmp_path / "yok", "rw,fixed"),  # klasor yok: atlanir
        parca(sabit, None),  # opts bos olsa da cokmez
    ]
    sahte = types.SimpleNamespace(disk_partitions=lambda all=False: parcalar)
    monkeypatch.setitem(sys.modules, "psutil", sahte)
    s, c = di.surucu_listesi()
    assert s == [str(sabit), str(sabit)]
    assert c == [str(usb)]


def test_isci_kontrol_hatasinda_olmez_sonraki_dosyayi_isler(tmp_path, monkeypatch):
    kotu = tmp_path / "kotu.exe"
    iyi = tmp_path / "iyi.exe"
    kotu.write_bytes(b"a")
    iyi.write_bytes(EICAR)
    uyarilar = []
    iz = di.DosyaIzleyici(di.ZararliHashler(), uyarilar.append, bekle=lambda s: None)
    gercek = iz.kontrol_et

    def kontrol(yol, kaynak="disk"):
        if yol == str(kotu):
            raise RuntimeError("beklenmeyen")
        return gercek(yol, kaynak)

    monkeypatch.setattr(iz, "kontrol_et", kontrol)
    iz.baslat()
    try:
        assert iz.dosya_goruldu(str(kotu))
        assert iz.dosya_goruldu(str(iyi))
        for _ in range(100):
            if uyarilar:
                break
            di.time.sleep(0.05)
        assert len(uyarilar) == 1
    finally:
        iz.durdur()
