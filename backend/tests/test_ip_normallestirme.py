"""IP spellings must not get around the protected-address checks."""

import firewall


def test_ipv4_mapped_ipv6_kanonik_ipv4_olur():
    assert firewall.kanonik_ip("::ffff:8.8.8.8") == "8.8.8.8"
    assert firewall.kanonik_ip("::FFFF:8.8.8.8") == "8.8.8.8"


def test_gecersiz_ip_bos_doner():
    for kotu in ["", "abc", "1.1.1.1; calc", "8.8.8.8 ", None, 5]:
        assert firewall.kanonik_ip(kotu) in ("", "8.8.8.8")
    assert firewall.kanonik_ip("1.1.1.1; calc") == ""
    assert firewall.kanonik_ip(None) == ""


def test_mapped_ozel_adres_acik_sayilmaz():
    assert firewall._gecerli_acik_ip("::ffff:192.168.1.1") is None
    assert firewall._gecerli_acik_ip("::ffff:127.0.0.1") is None
    assert firewall._gecerli_acik_ip("fe80::1%eth0") is None


def test_mapped_acik_adres_ipv4_olarak_engellenir():
    assert str(firewall._gecerli_acik_ip("::ffff:8.8.8.8")) == "8.8.8.8"
