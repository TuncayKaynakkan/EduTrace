"""The engine log must accept what click.echo (Flask's start banner) writes to it."""

import click

from gunluk import DonenGunluk


def test_bytes_yazilabilir(tmp_path):
    yol = tmp_path / "engine.log"
    g = DonenGunluk(str(yol))
    assert g.write(b" * Serving Flask app\n") > 0
    g.flush()
    assert "Serving Flask app" in yol.read_text(encoding="utf-8")


def test_click_echo_loga_yazar(tmp_path):
    yol = tmp_path / "engine.log"
    g = DonenGunluk(str(yol))
    click.echo(" * Running on http://127.0.0.1:5000", file=g)
    click.echo(b" * Debug mode: off", file=g)
    g.flush()
    metin = yol.read_text(encoding="utf-8")
    assert "Running on" in metin and "Debug mode" in metin
