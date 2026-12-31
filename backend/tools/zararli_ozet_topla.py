"""Collect known-bad file SHA-256 values from openly licensed research repositories.

Usage: ``python zararli_ozet_topla.py <clones> <output>`` where ``<clones>`` holds
one folder per source (see ``KAYNAKLAR``). Only sources whose licence allows use
in a commercial product are listed here. Only fields that name a malicious sample
are read: prose, certificate hashes and vulnerable (not malicious) drivers are not.
"""

from __future__ import annotations

import re
import sys
from hashlib import sha256
from pathlib import Path

LISTE = "zararli_sha256.txt"

# folder -> (name, licence, address)
KAYNAKLAR = {
    "eset": ("ESET malware-ioc", "BSD-2-Clause", "https://github.com/eset/malware-ioc"),
    "talos": ("Cisco Talos IOCs", "CC0-1.0", "https://github.com/Cisco-Talos/IOCs"),
    "signature-base": ("signature-base, Florian Roth and contributors", "Detection Rule License 1.1",
                       "https://github.com/Neo23x0/signature-base"),
    "loldrivers": ("LOLDrivers (malicious drivers only)", "Apache-2.0", "https://github.com/magicsword-io/LOLDrivers"),
}
# A source that shrinks below this changed its layout; publish nothing rather than a thin list
EN_AZ = {"eset": 4000, "talos": 4000, "signature-base": 700, "loldrivers": 150}

_OZET = r"([0-9a-fA-F]{64})"
_SATIR_BASI = re.compile(rf"^\s*{_OZET}(?![0-9a-zA-Z])(?=\s*(?:$|[;,(*]|\s\S+$|\s\())", re.MULTILINE)
_STIX = re.compile(rf"file:hashes\.'?SHA-?256'?\s*=\s*'{_OZET}'")
# A sample's own hash; the indented one under Authentihash has four spaces
_SURUCU = re.compile(rf"^(?:- |  )SHA256:\s*['\"]?{_OZET}", re.MULTILINE)
_KOTU_AMACLI = re.compile(r"^Category:\s*malicious\s*$", re.MULTILINE | re.IGNORECASE)
_HARIC = {sha256(b"").hexdigest()}


def _oku(yol: Path) -> str:
    if yol.is_symlink() or not yol.is_file():
        return ""
    return yol.read_text(encoding="utf-8", errors="replace")


def _bul(dosyalar, desen: re.Pattern) -> set[str]:
    return {m.lower() for yol in dosyalar for m in desen.findall(_oku(yol))} - _HARIC


def topla(kok: Path) -> dict[str, set[str]]:
    """Hashes per source folder under ``kok``."""
    talos = kok / "talos"
    suruculer = [y for y in (kok / "loldrivers" / "yaml").glob("*.y*ml") if _KOTU_AMACLI.search(_oku(y))]
    return {
        "eset": _bul((kok / "eset").rglob("*.sha256"), _SATIR_BASI),
        "talos": _bul(talos.rglob("*.txt"), _SATIR_BASI) | _bul(talos.rglob("*.json"), _STIX),
        "signature-base": _bul([kok / "signature-base" / "iocs" / "hash-iocs.txt"], _SATIR_BASI),
        "loldrivers": _bul(suruculer, _SURUCU),
    }


def yayinla(kok: Path, hedef: Path, en_az: dict[str, int] = EN_AZ) -> int:
    """Write the merged list and the licence notices; raises ValueError if a source shrank."""
    kaynaklar = topla(kok)
    for ad, asgari in en_az.items():
        if len(kaynaklar[ad]) < asgari:
            raise ValueError(f"{ad}: {len(kaynaklar[ad])} ozet, en az {asgari} bekleniyordu")
    tum = sorted(set().union(*kaynaklar.values()))
    notlar = ["# Sources of the known-bad hash list", "",
              "Collected by EduTrace from the repositories below. Each keeps its own licence.", ""]
    for klasor, (ad, lisans, adres) in KAYNAKLAR.items():
        notlar += [f"## {ad}", "", f"{adres} - {lisans} - {len(kaynaklar[klasor])} hashes", ""]
        for dosya in sorted((kok / klasor).glob("LICENSE*")):
            notlar += ["````text", _oku(dosya).strip(), "````", ""]
    hedef.mkdir(parents=True, exist_ok=True)
    baslik = "# Known-bad SHA-256 values. Sources and licences: NOTICE.md beside this file.\n"
    (hedef / LISTE).write_text(baslik + "".join(f"{o}\n" for o in tum), encoding="ascii", newline="\n")
    (hedef / "NOTICE.md").write_text("\n".join(notlar), encoding="utf-8", newline="\n")
    return len(tum)


if __name__ == "__main__":
    print(f"{yayinla(Path(sys.argv[1]), Path(sys.argv[2]))} ozet yazildi")
