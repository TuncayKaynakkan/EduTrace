"""The engine loads the downloaded list and refreshes it only while file watching is on."""

import sys
from hashlib import sha256
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import edutrace_ultimate as et  # noqa: E402

OZET = sha256(b"listed").hexdigest()


@pytest.fixture
def motor(monkeypatch, tmp_path):
    monkeypatch.setattr(et, "_istihbarat_klasoru", lambda: str(tmp_path))
    monkeypatch.setattr(et, "zararli_indirici", et.ZararliListeIndirici(str(tmp_path)))
    monkeypatch.setattr(et, "dosya_hashleri", et.ZararliHashler())
    return tmp_path


def test_refresh_loads_the_downloaded_list_into_the_watcher(motor, monkeypatch):
    def indir():
        Path(et.zararli_indirici.yol()).write_text(OZET)
        return True

    monkeypatch.setattr(et.zararli_indirici, "guncelle", indir)
    monkeypatch.setattr(type(et.dosya_izleyici), "calisiyor", property(lambda s: True))
    et.zararli_listesi_tazele()
    assert et.dosya_hashleri.bul(OZET)


def test_nothing_is_downloaded_while_watching_is_off(motor, monkeypatch):
    cagri = []
    monkeypatch.setattr(et.zararli_indirici, "guncelle", lambda: cagri.append(1))
    monkeypatch.setattr(type(et.dosya_izleyici), "calisiyor", property(lambda s: False))
    et.zararli_listesi_tazele()
    assert cagri == []
