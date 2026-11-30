"""Regression: everyday traffic must stay silent (a false alarm costs more trust than a miss)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from threat_rules import ThreatSignatureEngine  # noqa: E402

SYN, ACK, PSH, FIN = 0x02, 0x10, 0x08, 0x01
SUNUCU = "198.51.100.20"  # RFC 5737 documentation address


def test_tek_sunucuyla_uzun_https_oturumu_alarm_vermez():
    motor = ThreatSignatureEngine()
    motor.giden_tcp_kaydet(SUNUCU, 443)
    for _ in range(500):
        motor.kayit_ekle(SUNUCU, 51000, "TCP", PSH | ACK, sport=443)

    assert motor.analiz_et(SUNUCU, {}) is None


def test_ayni_porta_kisa_araliklarla_yeni_baglantilar_alarm_vermez():
    motor = ThreatSignatureEngine()
    motor.giden_tcp_kaydet(SUNUCU, 443)
    for i in range(10):
        motor.kayit_ekle(SUNUCU, 52000 + i, "TCP", SYN | ACK, sport=443)
        motor.kayit_ekle(SUNUCU, 52000 + i, "TCP", FIN | ACK, sport=443)

    assert motor.analiz_et(SUNUCU, {}) is None


def test_hic_kayit_olmayan_ip_icin_analiz_sessiz_kalir():
    assert ThreatSignatureEngine().analiz_et("192.0.2.1", {}) is None
