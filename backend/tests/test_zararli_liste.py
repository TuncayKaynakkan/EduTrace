"""The shipped known-bad hash list: how it is collected and how the engine downloads it."""

import os
import sys
from hashlib import sha256
from pathlib import Path

import pytest

KOK = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(KOK))
sys.path.insert(0, str(KOK / "tools"))

import zararli_liste as zl  # noqa: E402
import zararli_ozet_topla as topla_mod  # noqa: E402


def h(n: int) -> str:
    return sha256(str(n).encode()).hexdigest()


BOS = sha256(b"").hexdigest()


def yaz(yol: Path, metin: str) -> None:
    yol.parent.mkdir(parents=True, exist_ok=True)
    yol.write_text(metin, encoding="utf-8")


def depolar(kok: Path) -> None:
    yaz(kok / "eset/grup/samples.sha256", f"{h(1).upper()}  a.exe\n{BOS}\n")
    yaz(kok / "eset/grup/README.adoc", h(90))  # prose may quote hashes of clean files
    yaz(kok / "talos/2026/01/x.txt", f"{h(2)}\n{h(3)} (b.bin)\nsee also {h(91)}\n")
    yaz(kok / "talos/2026/01/x.json", f"\"pattern\": \"[file:hashes.SHA256 = '{h(4)}']\", \"id\": \"{h(92)}\"")
    yaz(kok / "signature-base/iocs/hash-iocs.txt", f"# {h(93)}\n{h(5)};Family\n{'a' * 32};md5\n")
    yaz(kok / "loldrivers/yaml/k.yaml", f"Category: malicious\nKnownVulnerableSamples:\n- Filename: k.sys\n  SHA256: {h(6)}\n  Authentihash:\n    SHA256: {h(94)}\n")
    yaz(kok / "loldrivers/yaml/z.yaml", f"Category: vulnerable driver\nKnownVulnerableSamples:\n- SHA256: {h(95)}\n")


def test_only_sample_hashes_are_collected_from_each_source(tmp_path):
    depolar(tmp_path)
    sonuc = topla_mod.topla(tmp_path)
    assert sonuc == {
        "eset": {h(1)},
        "talos": {h(2), h(3), h(4)},
        "signature-base": {h(5)},
        "loldrivers": {h(6)},
    }


def test_a_shrunken_source_publishes_nothing(tmp_path):
    depolar(tmp_path)
    hedef = tmp_path / "cikti"
    with pytest.raises(ValueError, match="eset"):
        topla_mod.yayinla(tmp_path, hedef, en_az={"eset": 2})
    assert not (hedef / topla_mod.LISTE).exists()


def test_published_folder_carries_the_list_and_every_licence(tmp_path):
    depolar(tmp_path)
    for ad in ("eset", "talos", "signature-base", "loldrivers"):
        yaz(tmp_path / ad / "LICENSE", f"licence of {ad}")
    hedef = tmp_path / "cikti"
    topla_mod.yayinla(tmp_path, hedef, en_az={})
    satirlar = [s for s in (hedef / topla_mod.LISTE).read_text().splitlines() if not s.startswith("#")]
    assert satirlar == sorted(h(n) for n in range(1, 7))
    notlar = (hedef / "NOTICE.md").read_text(encoding="utf-8")
    for ad in ("eset", "talos", "signature-base", "loldrivers"):
        assert f"licence of {ad}" in notlar


class Yanit:
    def __init__(self, icerik: bytes) -> None:
        self.content = icerik

    def raise_for_status(self) -> None:
        pass


def indirici(tmp_path, monkeypatch, icerik: bytes) -> "zl.ZararliListeIndirici":
    monkeypatch.setattr(zl.requests, "get", lambda *a, **k: Yanit(icerik))
    return zl.ZararliListeIndirici(str(tmp_path))


def liste(adet: int) -> bytes:
    return ("# header\n" + "".join(h(n) + "\n" for n in range(adet))).encode()


def test_a_good_download_is_stored_beside_the_users_own_list(tmp_path, monkeypatch):
    (tmp_path / "zararli_sha256.txt").write_text(h(7))
    iz = indirici(tmp_path, monkeypatch, liste(zl.EN_AZ_KAYIT))
    assert iz.guncelle() is True
    assert Path(iz.yol()).read_bytes() == liste(zl.EN_AZ_KAYIT)
    assert (tmp_path / "zararli_sha256.txt").read_text() == h(7)


@pytest.mark.parametrize("icerik", [b"<html>not found</html>", liste(3)])
def test_a_bad_download_keeps_the_previous_list(tmp_path, monkeypatch, icerik):
    iz = indirici(tmp_path, monkeypatch, icerik)
    Path(iz.yol()).write_bytes(b"previous")
    os.utime(iz.yol(), (0, 0))
    assert iz.guncelle() is False
    assert Path(iz.yol()).read_bytes() == b"previous"


def test_a_fresh_list_is_not_downloaded_again(tmp_path, monkeypatch):
    iz = indirici(tmp_path, monkeypatch, liste(zl.EN_AZ_KAYIT))
    Path(iz.yol()).write_bytes(b"fresh")
    assert iz.guncelle() is False
    assert Path(iz.yol()).read_bytes() == b"fresh"
