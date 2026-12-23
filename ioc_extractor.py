#!/usr/bin/env python3
"""
ioc_extractor.py — استخراج مؤشرات الاختراق (IOCs) من نص أو ملف.

يستخرج: عناوين IPv4، أسماء النطاقات، الروابط (URLs)، وبصمات MD5/SHA1/SHA256.
يدعم خيار --defang لتحويل الرابط/النطاق إلى صيغة آمنة للمشاركة (hxxp / [.]).

أمثلة:
    python ioc_extractor.py report.txt
    python ioc_extractor.py report.txt --defang --json
"""

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Dict, List, Set

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_RE = re.compile(r"https?://[^\s<>\"'()]+", re.IGNORECASE)
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,24}\b")
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")

TRAILING_PUNCT = ".,;:!?"


def _valid_ip(ip: str) -> bool:
    return all(0 <= int(part) <= 255 for part in ip.split("."))


def defang(text: str) -> str:
    return text.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")


def extract_iocs(text: str) -> Dict[str, List[str]]:
    ips: Set[str] = {ip for ip in IP_RE.findall(text) if _valid_ip(ip)}

    # إزالة علامات الترقيم الملتصقة بنهاية الرابط مثل النقطة أو الفاصلة
    urls: Set[str] = {u.rstrip(TRAILING_PUNCT) for u in URL_RE.findall(text)}

    domains: Set[str] = set(DOMAIN_RE.findall(text))
    # استبعاد العناوين التي هي أصلاً IPs من قائمة النطاقات
    domains = {d for d in domains if d not in ips and not IP_RE.fullmatch(d)}

    md5s = set(MD5_RE.findall(text))
    sha1s = {h for h in SHA1_RE.findall(text) if len(h) == 40}
    sha256s = set(SHA256_RE.findall(text))

    return {
        "ipv4": sorted(ips),
        "urls": sorted(urls),
        "domains": sorted(domains),
        "md5": sorted(md5s),
        "sha1": sorted(sha1s),
        "sha256": sorted(sha256s),
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="ioc_extractor.py",
        description="استخراج مؤشرات الاختراق من نص.",
    )
    parser.add_argument("file", type=Path, help="الملف النصي")
    parser.add_argument("--defang", action="store_true",
                        help="تحويل الروابط/النطاقات لصيغة آمنة (hxxp / [.])")
    parser.add_argument("--json", action="store_true", help="إخراج JSON")
    args = parser.parse_args()

    if not args.file.is_file():
        print(f"[!] الملف غير موجود: {args.file}")
        sys.exit(1)

    text = args.file.read_text(encoding="utf-8", errors="ignore")
    iocs = extract_iocs(text)

    if args.defang:
        for key in ("urls", "domains"):
            iocs[key] = [defang(x) for x in iocs[key]]

    if args.json:
        print(json.dumps(iocs, indent=2, ensure_ascii=False))
    else:
        for key, values in iocs.items():
            print(f"[*] {key} ({len(values)}):")
            for v in values:
                print(f"    {v}")


if __name__ == "__main__":
    main()
