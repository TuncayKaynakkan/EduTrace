"""Tests for the quarantine: nothing moves without a matching hash, and it is always undoable."""

import os
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ayarlar import GizliAyarlar  # noqa: E402
from karantina import Karantina, KarantinaHatasi  # noqa: E402

ICERIK = b"sahte zararli icerik"
HASH = sha256(ICERIK).hexdigest()


@pytest.fixture
def k(tmp_path):
    return Karantina(str(tmp_path / "karantina"), GizliAyarlar(str(tmp_path / "k.json"))), tmp_path


def _dosya(tmp_path, ad="a.exe", icerik=ICERIK):
    f = tmp_path / ad
    f.write_bytes(icerik)
    return str(f)


def test_karantinaya_alma_dosyayi_tasir_ve_kayit_tutar(k):
    kar, tmp = k
    yol = _dosya(tmp)
    kayit = kar.al(yol, HASH, "Test")
    assert not os.path.exists(yol)
    saklanan = tmp / "karantina" / (kayit["kimlik"] + ".karantina")
    assert saklanan.read_bytes() == ICERIK
    assert kar.listele()[0]["yol"] == yol and kar.listele()[0]["tespit"] == "Test"


def test_degismis_dosyaya_dokunulmaz(k):
    kar, tmp = k
    yol = _dosya(tmp, icerik=b"baska")
    with pytest.raises(KarantinaHatasi, match="değişmiş"):
        kar.al(yol, HASH)
    assert os.path.exists(yol) and kar.listele() == []


def test_olmayan_dosya_ve_sembolik_baglanti_reddedilir(k):
    kar, tmp = k
    with pytest.raises(KarantinaHatasi):
        kar.al(str(tmp / "yok.exe"), HASH)
    hedef = _dosya(tmp, "gercek.exe")
    baglanti = tmp / "b.exe"
    try:
        baglanti.symlink_to(hedef)
    except OSError:
        pytest.skip("symlinks not available")
    with pytest.raises(KarantinaHatasi):
        kar.al(str(baglanti), HASH)
    assert os.path.exists(hedef)


def test_silme_basarisizsa_orijinal_kalir_kopya_temizlenir(k, monkeypatch):
    kar, tmp = k
    yol = _dosya(tmp)

    gercek = os.remove

    def patla(p):
        if p == yol:  # only the original is locked; the copy can still be cleaned up
            raise PermissionError(13, "kullanimda")
        gercek(p)

    monkeypatch.setattr("karantina.os.remove", patla)
    with pytest.raises(KarantinaHatasi, match="kullanımda"):
        kar.al(yol, HASH)
    monkeypatch.undo()
    assert os.path.exists(yol)
    assert list((tmp / "karantina").glob("*")) == []
    assert kar.listele() == []


def test_geri_alma_dosyayi_ayni_yere_koyar(k):
    kar, tmp = k
    yol = _dosya(tmp)
    kimlik = kar.al(yol, HASH)["kimlik"]
    assert kar.geri_al(kimlik) == yol
    assert Path(yol).read_bytes() == ICERIK
    assert kar.listele() == [] and not (tmp / "karantina" / (kimlik + ".karantina")).exists()


def test_geri_alma_uzerine_yazmaz(k):
    kar, tmp = k
    yol = _dosya(tmp)
    kimlik = kar.al(yol, HASH)["kimlik"]
    Path(yol).write_bytes(b"yeni dosya")
    with pytest.raises(KarantinaHatasi, match="üzerine yazılmadı"):
        kar.geri_al(kimlik)
    assert Path(yol).read_bytes() == b"yeni dosya" and len(kar.listele()) == 1


def test_geri_alma_degismis_karantina_dosyasini_reddeder(k):
    kar, tmp = k
    kimlik = kar.al(_dosya(tmp), HASH)["kimlik"]
    (tmp / "karantina" / (kimlik + ".karantina")).write_bytes(b"kurcalandi")
    with pytest.raises(KarantinaHatasi, match="değişmiş"):
        kar.geri_al(kimlik)


def test_bilinmeyen_kimlik_ve_eski_klasor_yoksa(k):
    kar, tmp = k
    with pytest.raises(KarantinaHatasi, match="kayıt yok"):
        kar.geri_al("yok")
    (tmp / "alt").mkdir()
    kimlik = kar.al(_dosya(tmp / "alt"), HASH)["kimlik"]
    (tmp / "alt" / "a.exe").unlink(missing_ok=True)
    os.rmdir(tmp / "alt")
    with pytest.raises(KarantinaHatasi, match="klasör"):
        kar.geri_al(kimlik)


def test_karantina_dosyasi_kaybolduysa_geri_alma_reddeder(k):
    kar, tmp = k
    kimlik = kar.al(_dosya(tmp), HASH)["kimlik"]
    (tmp / "karantina" / (kimlik + ".karantina")).unlink()
    with pytest.raises(KarantinaHatasi, match="bulunamadı"):
        kar.geri_al(kimlik)
    assert len(kar.listele()) == 1  # the record stays so the user sees what happened


def test_kopya_dogrulanamazsa_orijinal_yerinde_kalir_kopya_silinir(k, monkeypatch):
    kar, tmp = k
    yol = _dosya(tmp)
    # Right after the copy, simulate a corrupted write: the copy's hash is wrong
    gercek_kopya = __import__("shutil").copy2

    def bozuk_kopya(kaynak, hedef, *a, **kw):
        gercek_kopya(kaynak, hedef, *a, **kw)
        Path(hedef).write_bytes(b"bozuk")

    monkeypatch.setattr("karantina.shutil.copy2", bozuk_kopya)
    with pytest.raises(KarantinaHatasi, match="Kopya doğrulanamadı"):
        kar.al(yol, HASH)
    monkeypatch.undo()
    assert Path(yol).read_bytes() == ICERIK
    assert list((tmp / "karantina").glob("*")) == []
    assert kar.listele() == []


def test_geri_alma_kopyasi_bozulursa_karantinada_kalir(k, monkeypatch):
    kar, tmp = k
    yol = _dosya(tmp)
    kimlik = kar.al(yol, HASH)["kimlik"]
    gercek_kopya = __import__("shutil").copy2

    def bozuk_kopya(kaynak, hedef, *a, **kw):
        gercek_kopya(kaynak, hedef, *a, **kw)
        Path(hedef).write_bytes(b"bozuk")

    monkeypatch.setattr("karantina.shutil.copy2", bozuk_kopya)
    with pytest.raises(KarantinaHatasi, match="Kopya doğrulanamadı"):
        kar.geri_al(kimlik)
    monkeypatch.undo()
    assert not os.path.exists(yol)  # the bad copy is removed
    assert (tmp / "karantina" / (kimlik + ".karantina")).read_bytes() == ICERIK
    assert len(kar.listele()) == 1


def test_geri_alma_izin_hatasinda_kayit_ve_karantina_dosyasi_korunur(k, monkeypatch):
    kar, tmp = k
    yol = _dosya(tmp)
    kimlik = kar.al(yol, HASH)["kimlik"]

    def patla(*a, **kw):
        raise PermissionError(13, "erisim reddedildi")

    monkeypatch.setattr("karantina.shutil.copy2", patla)
    with pytest.raises(KarantinaHatasi, match="Geri alınamadı"):
        kar.geri_al(kimlik)
    monkeypatch.undo()
    assert (tmp / "karantina" / (kimlik + ".karantina")).exists()
    assert len(kar.listele()) == 1


def test_liste_en_yeniden_eskiye_ve_bozuk_kayit_atlanir(k, monkeypatch):
    kar, tmp = k
    zamanlar = iter([100.0, 200.0])
    monkeypatch.setattr("karantina.time.time", lambda: next(zamanlar))
    a = kar.al(_dosya(tmp, "a.exe"), HASH)["kimlik"]
    b = kar.al(_dosya(tmp, "b.exe"), HASH)["kimlik"]
    kar._kayitlar.guncelle({"bozuk": "metin"})
    assert [r["kimlik"] for r in kar.listele()] == [b, a]


def _klasor_baglantisi(baglanti, hedef):
    """A directory junction on Windows (needs no privilege), a symlink elsewhere."""
    if sys.platform == "win32":
        subprocess.run(["cmd", "/c", "mklink", "/J", str(baglanti), str(hedef)], check=True, capture_output=True)
    else:
        os.symlink(hedef, baglanti, target_is_directory=True)


def test_klasor_sonradan_baglantiya_cevrilirse_geri_alinmaz(k):
    # The elevated engine must not be steered into writing somewhere else
    kar, tmp = k
    (tmp / "indirilen").mkdir()
    (tmp / "sistem").mkdir()
    kimlik = kar.al(_dosya(tmp / "indirilen"), HASH)["kimlik"]
    (tmp / "indirilen").rmdir()
    _klasor_baglantisi(tmp / "indirilen", tmp / "sistem")
    with pytest.raises(KarantinaHatasi, match="yönlendiriliyor"):
        kar.geri_al(kimlik)
    assert list((tmp / "sistem").iterdir()) == []
    assert (tmp / "karantina" / (kimlik + ".karantina")).exists()


def test_bastan_beri_baglanti_olan_klasore_geri_alinabilir(k):
    kar, tmp = k
    (tmp / "gercek").mkdir()
    _klasor_baglantisi(tmp / "indirilen", tmp / "gercek")
    yol = _dosya(tmp / "indirilen")
    kimlik = kar.al(yol, HASH)["kimlik"]
    assert kar.geri_al(kimlik) == yol
    assert (tmp / "gercek" / "a.exe").read_bytes() == ICERIK
