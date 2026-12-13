"""Tests for the quarantine: nothing moves without a matching hash, and it is always undoable."""

import os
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
