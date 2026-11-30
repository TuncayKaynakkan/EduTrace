"""Weekly review list for the attack knowledge base (run by .github/workflows/saldiri-taslak.yml).

Reads CISA's Known Exploited Vulnerabilities catalogue, keeps what was added in the
last days and writes a Markdown report. With GEMINI_API_KEY set it also asks Gemini
to draft pack entries; those pass the same schema check the engine applies, and a
person still reviews them before they reach data/saldiri_bilgisi.json.

Nothing here changes the published pack. It only prepares material for a human.
"""

from __future__ import annotations

import json
import os
import sys
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import saldiri_bilgisi as sb  # noqa: E402

KEV_ADRESI = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
GUN = 8  # one day more than the weekly schedule, so a late run misses nothing
MAKS_MADDE = 40


def yeni_maddeler(katalog: dict[str, Any], bugun: date, gun: int = GUN) -> list[dict[str, Any]]:
    """Catalogue entries added in the last ``gun`` days, newest first."""
    sinir = bugun - timedelta(days=gun)
    secilen = []
    for m in katalog.get("vulnerabilities", []):
        try:
            eklendi = datetime.strptime(str(m.get("dateAdded", "")), "%Y-%m-%d").date()
        except ValueError:
            continue
        if eklendi >= sinir:
            secilen.append({**m, "_tarih": eklendi})
    secilen.sort(key=lambda m: m["_tarih"], reverse=True)
    return secilen[:MAKS_MADDE]


def rapor_yaz(maddeler: list[dict[str, Any]], taslaklar: list[dict[str, Any]], bugun: date) -> str:
    """The Markdown body of the weekly issue."""
    satirlar = [
        f"# Saldırı bilgisi haftalık taslak ({bugun.isoformat()})",
        "",
        "CISA KEV kataloğuna son günlerde eklenenler. Ağdan istismar edilebilen ve uygulamanın tespit ettiği "
        "türlere (tarama, flood, uzaktan erişim servisleri, botnet) bağlanabilenler için "
        "`data/saldiri_bilgisi.json` dosyasına girdi eklemeyi değerlendirin.",
        "",
    ]
    if maddeler:
        satirlar += ["| CVE | Ürün | Açıklama |", "|---|---|---|"]
        for m in maddeler:
            ad = f"{m.get('vendorProject', '?')} {m.get('product', '')}".strip()
            aciklama = str(m.get("shortDescription", "")).replace("|", "/").replace("\n", " ")[:200]
            satirlar.append(f"| {m.get('cveID', '?')} | {ad} | {aciklama} |")
    else:
        satirlar.append("Bu hafta yeni madde yok.")
    if taslaklar:
        satirlar += [
            "",
            "## Gemini taslak girdileri (şemadan geçti, ama insan gözüyle okunmadı)",
            "",
            "```json",
            json.dumps(taslaklar, ensure_ascii=False, indent=2),
            "```",
        ]
    return "\n".join(satirlar) + "\n"


def gemini_taslagi(maddeler: list[dict[str, Any]], anahtar: str) -> list[dict[str, Any]]:
    """Draft pack entries with Gemini; only entries that pass the engine's schema check are kept."""
    from google import genai

    ozet = "\n".join(
        f"- {m.get('cveID')}: {m.get('vendorProject')} {m.get('product')} - {m.get('shortDescription', '')[:160]}"
        for m in maddeler
    )
    istem = (
        "Sen bir siber guvenlik egitmenisin. Asagidaki yeni istismar edilen zafiyetlerden SADECE ag duzeyinde "
        "tespit edilebilen saldiri turleriyle (tarama, flood, uzaktan erisim servisine saldiri, botnet) dogrudan "
        "ilgili olanlar icin en fazla 3 girdi yaz. Cikti yalniz JSON liste olsun. Her girdi: "
        '{"id": "kucuk-harf-tire", "eslesme": ["saldiri adinda gecebilecek 4+ harfli ascii anahtar"], '
        '"tr": {"analiz": "", "hasar": "", "onlem": ""}, "en": {"analiz": "", "hasar": "", "onlem": ""}}. '
        "Her metin 1-3 cumle, ogrenciye anlasilir.\n\n" + ozet
    )
    istemci = genai.Client(api_key=anahtar)
    yanit = istemci.models.generate_content(model=os.getenv("GEMINI_MODEL", "gemini-2.5-flash"), contents=istem)
    metin = (yanit.text or "").strip().removeprefix("```json").removeprefix("```").removesuffix("```").strip()
    try:
        ham = json.loads(metin)
    except ValueError:
        return []
    if not isinstance(ham, list):
        return []
    temiz = (sb.gecerli_girdi(g) for g in ham[:3])
    return [g for g in temiz if g is not None]


def main() -> None:
    yanit = requests.get(KEV_ADRESI, timeout=30)
    yanit.raise_for_status()
    maddeler = yeni_maddeler(yanit.json(), date.today())
    taslaklar: list[dict[str, Any]] = []
    anahtar = os.getenv("GEMINI_API_KEY", "").strip()
    if anahtar and maddeler:
        try:
            taslaklar = gemini_taslagi(maddeler, anahtar)
        except Exception as exc:  # the list alone is still useful
            print(f"Gemini taslagi uretilemedi: {type(exc).__name__}", file=sys.stderr)
    cikti = Path(os.getenv("TASLAK_CIKTI", "saldiri-taslak.md"))
    cikti.write_text(rapor_yaz(maddeler, taslaklar, date.today()), encoding="utf-8")
    print(f"{len(maddeler)} madde, {len(taslaklar)} taslak girdi -> {cikti}")


if __name__ == "__main__":
    main()
