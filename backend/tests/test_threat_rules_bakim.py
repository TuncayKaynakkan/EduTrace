"""Tests for the signature engine's bookkeeping: reply table pruning and history reset."""

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from threat_rules import ThreatSignatureEngine  # noqa: E402

IP = "203.0.113.50"  # RFC 5737 test address


def test_giden_akis_tablosu_siniri_asinca_eskiler_silinir():
    motor = ThreatSignatureEngine(window_seconds=60)
    eski = time.time() - 600
    for i in range(5000):
        motor._giden_akislar[("UDP", "198.51.100.1", 1000 + i)] = eski

    motor.giden_udp_kaydet("198.51.100.2", 53)

    assert len(motor._giden_akislar) == 1
    assert motor.udp_yanit_mi("198.51.100.2", 53)


def test_pencere_disindaki_giden_akis_yanit_sayilmaz():
    motor = ThreatSignatureEngine(window_seconds=60)
    motor._giden_akislar[("UDP", "198.51.100.3", 53)] = time.time() - 120

    assert not motor.udp_yanit_mi("198.51.100.3", 53)


def test_sifirla_gecmisi_siler_ve_bilinmeyen_ip_hata_vermez():
    motor = ThreatSignatureEngine()
    motor.kayit_ekle(IP, 80, "TCP", 0x02)
    assert IP in motor._history

    motor.sifirla(IP)
    motor.sifirla("198.51.100.99")

    assert IP not in motor._history
    assert motor.analiz_et(IP, {}) is None
