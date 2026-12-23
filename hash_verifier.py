#!/usr/bin/env python3
"""
hash_verifier.py — حساب بصمات MD5/SHA1/SHA256/SHA512 والتحقق من سلامة الملفات.

يستخدم القراءة التدفقية (chunks) لدعم الملفات الكبيرة، ومقارنة آمنة ضد
هجمات التوقيت عبر hmac.compare_digest.

أمثلة:
    python hash_verifier.py file.bin
    python hash_verifier.py file.bin --algo sha256 --expected <hex>
    python hash_verifier.py file.bin --json
"""

import argparse
import hashlib
import hmac
import json
import sys
from pathlib import Path
from typing import Dict, Optional

ALGOS = ("md5", "sha1", "sha256", "sha512")
CHUNK_SIZE = 65536


def compute_hashes(path: Path) -> Dict[str, str]:
    """حساب جميع البصمات في مرور واحد على الملف."""
    if not path.is_file():
        raise FileNotFoundError(f"الملف غير موجود: {path}")

    hashers = {name: hashlib.new(name) for name in ALGOS}
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(CHUNK_SIZE), b""):
            for h in hashers.values():
                h.update(chunk)
    return {name: h.hexdigest() for name, h in hashers.items()}


def verify_hash(path: Path, algo: str, expected: str) -> bool:
    """التحقق من بصمة معينة بمقارنة آمنة ضد هجمات التوقيت."""
    if algo not in ALGOS:
        raise ValueError(f"خوارزمية غير مدعومة: {algo}")
    actual = compute_hashes(path)[algo]
    return hmac.compare_digest(actual.lower(), expected.strip().lower())


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="hash_verifier.py",
        description="حساب بصمات الملفات والتحقق من سلامتها.",
    )
    parser.add_argument("file", type=Path, help="الملف المراد فحصه")
    parser.add_argument("--algo", choices=ALGOS, default="sha256",
                        help="الخوارزمية المستخدمة للمقارنة (افتراضي: sha256)")
    parser.add_argument("--expected", help="البصمة المتوقعة للمقارنة")
    parser.add_argument("--json", action="store_true", help="إخراج JSON")
    args = parser.parse_args()

    try:
        hashes = compute_hashes(args.file)
    except FileNotFoundError as exc:
        print(f"[!] {exc}")
        sys.exit(1)

    if args.json:
        print(json.dumps(hashes, indent=2))
    else:
        print(f"[*] الملف: {args.file}")
        for name in ALGOS:
            print(f"    {name.upper():7s}: {hashes[name]}")

    if args.expected:
        ok = verify_hash(args.file, args.algo, args.expected)
        status = "مطابقة ✅" if ok else "غير مطابقة ❌"
        print(f"[*] التحقق ({args.algo}): {status}")
        sys.exit(0 if ok else 2)


if __name__ == "__main__":
    main()