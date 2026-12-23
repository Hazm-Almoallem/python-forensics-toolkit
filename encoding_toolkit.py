#!/usr/bin/env python3
"""
encoding_toolkit.py — صندوق ترميزات وفك ترميزات مفيد في التحليل والـ CTF.

يدعم: Base64، Hex، URL، ROT13، وفك JWT (Header/Payload دون التحقق من التوقيع).

أمثلة:
    python encoding_toolkit.py b64-encode "hello world"
    python encoding_toolkit.py b64-decode "aGVsbG8gd29ybGQ="
    python encoding_toolkit.py hex-encode "abc"
    python encoding_toolkit.py url-decode "hello%20world"
    python encoding_toolkit.py rot13 "uryyb"
    python encoding_toolkit.py jwt-decode "eyJhbGciOi..."
"""

import argparse
import base64
import binascii
import codecs
import json
import sys
from typing import Any, Dict
from urllib.parse import quote, unquote


def b64_encode(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def b64_decode(text: str) -> str:
    return base64.b64decode(text.encode("ascii"), validate=True).decode("utf-8")


def hex_encode(text: str) -> str:
    return text.encode("utf-8").hex()


def hex_decode(text: str) -> str:
    return bytes.fromhex(text).decode("utf-8")


def url_encode(text: str) -> str:
    return quote(text, safe="")


def url_decode(text: str) -> str:
    return unquote(text)


def rot13(text: str) -> str:
    return codecs.decode(text, "rot_13")


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + pad)


def jwt_decode(token: str) -> Dict[str, Any]:
    """فك Header و Payload لـ JWT دون التحقق من التوقيع (لأغراض التحليل فقط)."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("صيغة JWT غير صالحة (يجب أن تحتوي 3 أجزاء مفصولة بنقطة).")
    header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
    payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    return {"header": header, "payload": payload, "signature_present": bool(parts[2])}


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="encoding_toolkit.py",
        description="ترميز/فك ترميز Base64 و Hex و URL و ROT13 و JWT.",
    )
    parser.add_argument(
        "action",
        choices=[
            "b64-encode", "b64-decode",
            "hex-encode", "hex-decode",
            "url-encode", "url-decode",
            "rot13", "jwt-decode",
        ],
        help="العملية المطلوبة",
    )
    parser.add_argument("text", help="النص أو الرمز المراد معالجته")
    args = parser.parse_args()

    try:
        if args.action == "b64-encode":
            out = b64_encode(args.text)
        elif args.action == "b64-decode":
            out = b64_decode(args.text)
        elif args.action == "hex-encode":
            out = hex_encode(args.text)
        elif args.action == "hex-decode":
            out = hex_decode(args.text)
        elif args.action == "url-encode":
            out = url_encode(args.text)
        elif args.action == "url-decode":
            out = url_decode(args.text)
        elif args.action == "rot13":
            out = rot13(args.text)
        else:  # jwt-decode
            out = json.dumps(jwt_decode(args.text), indent=2, ensure_ascii=False)
    except (binascii.Error, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        print(f"[!] فشل التنفيذ: {exc}")
        sys.exit(1)

    print(out)


if __name__ == "__main__":
    main()