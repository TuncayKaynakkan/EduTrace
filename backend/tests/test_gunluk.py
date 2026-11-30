"""Engine log file: timestamps and size-limited rotation."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gunluk import DonenGunluk  # noqa: E402


def test_gunluk_satirlara_zaman_damgasi_ekler(tmp_path):
    g = DonenGunluk(str(tmp_path / "engine.log"))
    g.write("[+] merhaba\n")
    g.write("parca ")
    g.write("birlesti\n")
    g.flush()
    satirlar = (tmp_path / "engine.log").read_text(encoding="utf-8").splitlines()
    assert len(satirlar) == 2
    assert satirlar[0][4] == "-" and satirlar[0].endswith("[+] merhaba")
    assert satirlar[1].endswith("parca birlesti")


def test_gunluk_boyut_asilinca_doner_ve_yedek_sayisini_asmaz(tmp_path):
    yol = tmp_path / "engine.log"
    g = DonenGunluk(str(yol), maks_bayt=200, yedek=2)
    for i in range(60):
        g.write(f"satir {i} " + "x" * 40 + "\n")
    g.flush()
    dosyalar = sorted(p.name for p in tmp_path.iterdir())
    assert dosyalar == ["engine.log", "engine.log.1", "engine.log.2"]
    assert yol.stat().st_size < 200 + 100  # the live file stays near the limit


def test_gunluk_kapali_dosyada_motoru_dusurmez(tmp_path):
    g = DonenGunluk(str(tmp_path / "engine.log"))
    g._dosya.close()
    assert g.write("hata vermemeli\n") > 0
    g.flush()
