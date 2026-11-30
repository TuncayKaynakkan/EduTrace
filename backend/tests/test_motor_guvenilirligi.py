"""Engine reliability: log rotation, bounded capture, heartbeat, isolated failures, ML pool."""

import socket
import sys
import time
from collections import deque
from pathlib import Path

import pytest
from scapy.all import IP, TCP

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import edutrace_ultimate as et  # noqa: E402
from threat_rules import ThreatSignatureEngine  # noqa: E402

BIZ = "192.168.1.10"


class _DonguyuDurdur(Exception):
    """Raised from the mocked time.sleep to break out of the infinite loop."""


@pytest.fixture(autouse=True)
def _saglik_sifirla(monkeypatch):
    monkeypatch.setattr(et, "SAGLIK", dict(et.SAGLIK))
    monkeypatch.setattr(et, "imza_motoru", ThreatSignatureEngine())
    monkeypatch.setattr(et, "YEREL_ADRESLER", {"127.0.0.1", BIZ})


# --- bounded capture ----------------------------------------------------------------

def _paket(src, dport):
    return IP(src=src, dst=BIZ) / TCP(sport=40000, dport=dport, flags="S")


def _yakala(monkeypatch, paketler):
    def sniff(**k):
        assert k["store"] is False  # packets are counted, never kept
        for paket in paketler:
            k["prn"](paket)

    monkeypatch.setattr(et, "sniff", sniff)
    return et.ag_ronto_cek(3)


def test_yakalama_paket_ust_siniri_asilinca_sayim_surer_ayrinti_durur(monkeypatch):
    monkeypatch.setattr(et, "MAKS_PENCERE_PAKET", 5)
    paketler = [_paket("203.0.113.9", 1000 + i) for i in range(20)]
    stats = _yakala(monkeypatch, paketler)
    assert stats["203.0.113.9"]["p"] == 20  # the flood source stays visible
    assert len(stats["203.0.113.9"]["pt"]) == 5  # detail stopped at the cap
    assert et.SAGLIK["asiri_yuk"] is True


def test_yakalama_kaynak_ust_siniri_yeni_kaynaklari_yok_sayar(monkeypatch):
    monkeypatch.setattr(et, "MAKS_PENCERE_IP", 2)
    stats = _yakala(monkeypatch, [_paket(f"203.0.113.{i}", 80) for i in range(1, 6)])
    assert len(stats) == 2
    assert et.SAGLIK["asiri_yuk"] is True


def test_normal_yukte_asiri_yuk_isareti_kalkar(monkeypatch):
    et.SAGLIK["asiri_yuk"] = True
    _yakala(monkeypatch, [_paket("203.0.113.9", 80)])
    assert et.SAGLIK["asiri_yuk"] is False


# --- heartbeat ----------------------------------------------------------------------

def test_saglik_sinyali_dongu_durunca_calismiyor_der():
    et.SAGLIK["son_dongu"] = time.time()
    assert et.motor_sagligi()["calisiyor"] is True
    et.SAGLIK["son_dongu"] = time.time() - et.SAGLIK_ZAMAN_ASIMI - 1
    assert et.motor_sagligi()["calisiyor"] is False


def test_analiz_hatasi_dongusunu_oldurmez_ve_saglikta_gorunur(monkeypatch):
    def patla(*_a, **_k):
        raise RuntimeError("beklenmedik")

    def dur(_saniye):
        raise _DonguyuDurdur

    monkeypatch.setattr(et, "ag_ronto_cek", lambda _s: {})
    monkeypatch.setattr(et, "_pencereyi_isle", patla)
    monkeypatch.setattr(et.time, "sleep", dur)
    et.SAGLIK["son_dongu"] = 0.0

    with pytest.raises(_DonguyuDurdur):  # reached the retry sleep instead of dying
        et.edutrace_sentinel_motoru()

    saglik = et.motor_sagligi()
    assert "RuntimeError" in saglik["hata"]
    assert saglik["calisiyor"] is True  # capture itself still works


def test_yakalama_hatasinda_npcap_isaretlenir_ve_calismiyor_olur(monkeypatch):
    def npcap_yok(_sure):
        raise OSError("Npcap/WinPcap is not installed")

    def dur(_saniye):
        raise _DonguyuDurdur

    monkeypatch.setattr(et, "ag_ronto_cek", npcap_yok)
    monkeypatch.setattr(et, "_last_npcap_warn", 0.0)
    monkeypatch.setattr(et.socketio, "emit", lambda *a, **k: None)
    monkeypatch.setattr(et.time, "sleep", dur)
    et.SAGLIK["son_dongu"] = time.time() - et.SAGLIK_ZAMAN_ASIMI - 1

    with pytest.raises(_DonguyuDurdur):
        et.edutrace_sentinel_motoru()

    saglik = et.motor_sagligi()
    assert saglik["npcap_yok"] is True and saglik["calisiyor"] is False


def test_bir_kaynaktaki_hata_digerlerini_atlatmaz(monkeypatch):
    islenen = []

    def isle(ip, veri, su_an, anomali):
        if ip == "203.0.113.1":
            raise ValueError("bozuk")
        islenen.append(ip)

    monkeypatch.setattr(et, "_ip_isle", isle)
    veri = {"p": 1, "pt": set(), "udp_p": 0, "icmp_p": 0}
    et._pencereyi_isle({"203.0.113.1": veri, "203.0.113.2": veri}, time.time(), False, time.time(), time.time())
    assert islenen == ["203.0.113.2"]


# --- ML ------------------------------------------------------------------------------

def test_egitim_havuzu_genis_taramayi_ve_alarm_veren_kaynagi_ogrenmez(monkeypatch):
    monkeypatch.setattr(et, "_last_threat_time", {"203.0.113.7": time.time()})
    assert et._egitime_uygun_mu("203.0.113.1", 3) is True
    assert et._egitime_uygun_mu("203.0.113.1", et.EGITIM_MAX_PORT_SAYISI + 1) is False
    assert et._egitime_uygun_mu("203.0.113.7", 3) is False


def test_temiz_trafik_havuza_girer_genis_olan_girmez(monkeypatch):
    havuz: deque = deque(maxlen=100)
    monkeypatch.setattr(et, "dinamik_egitim_havuzu", havuz)
    monkeypatch.setattr(et.imza_motoru, "analiz_et", lambda ip, veri: None)
    monkeypatch.setattr(et, "emit_temiz_trafik", lambda ip, p: None)
    dar = {"p": 5, "pt": {80, 443}, "udp_p": 0, "icmp_p": 0}
    genis = {"p": 30, "pt": set(range(1000, 1030)), "udp_p": 0, "icmp_p": 0}
    et._ip_isle("203.0.113.1", dar, time.time(), 1)
    et._ip_isle("203.0.113.2", genis, time.time(), 1)
    assert list(havuz) == [{"p": 5, "pt": 2}]


def test_ml_tahmini_tum_kaynaklar_icin_tek_cagrida_yapilir(monkeypatch):
    class SahteModel:
        cagri = 0

        def predict(self, tablo):
            SahteModel.cagri += 1
            return [-1 if satir.p > 100 else 1 for satir in tablo.itertuples()]

    monkeypatch.setattr(et, "yapay_zeka", SahteModel())
    monkeypatch.setattr(et, "BEYAZ_LISTE", {"203.0.113.3"})
    veri = lambda p: {"p": p, "pt": {80}, "udp_p": 0, "icmp_p": 0}  # noqa: E731
    sonuc = et._ml_tahminleri(
        {"203.0.113.1": veri(500), "203.0.113.2": veri(5), "203.0.113.3": veri(500), BIZ: veri(500)}
    )
    assert SahteModel.cagri == 1
    assert sonuc == {"203.0.113.1": -1, "203.0.113.2": 1}  # allow-listed and own addresses skipped


# --- port ----------------------------------------------------------------------------

def test_kullanimdaki_port_musait_degil_bos_port_musait():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen()
    port = s.getsockname()[1]
    assert et.port_musait_mi("127.0.0.1", port) is False
    s.close()
    assert et.port_musait_mi("127.0.0.1", port) is True
