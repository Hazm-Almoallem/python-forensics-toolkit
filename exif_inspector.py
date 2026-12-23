#!/usr/bin/env python3
"""
exif_inspector.py — قراءة بيانات EXIF من الصور وإزالتها لحماية الخصوصية.

يعتمد على Pillow. يعرض وسوم EXIF (مثل الكاميرا، التاريخ، GPS إن وُجد)،
ويدعم --strip لإنتاج نسخة نظيفة من البيانات الوصفية.

أمثلة:
    python exif_inspector.py photo.jpg
    python exif_inspector.py photo.jpg --json
    python exif_inspector.py photo.jpg --strip clean.jpg
"""

import argparse
import json
import sys
from pathlib import Path
from typing import Dict

from PIL import Image, ExifTags


def read_exif(path: Path) -> Dict[str, str]:
    with Image.open(path) as img:
        exif = img.getexif()
        result: Dict[str, str] = {}
        for tag_id, value in exif.items():
            tag = ExifTags.TAGS.get(tag_id, str(tag_id))
            # تحويل القيم الثنائية إلى نص آمن للعرض
            if isinstance(value, bytes):
                value = value.decode("utf-8", errors="replace")
            result[str(tag)] = str(value)
        return result


def strip_exif(input_path: Path, output_path: Path) -> None:
    """حفظ الصورة دون بيانات EXIF (إعادة إنشاء الصورة تلقائياً تُسقط الوسوم)."""
    with Image.open(input_path) as img:
        # إنشاء نسخة جديدة نظيفة من البيانات الوصفية
        clean = Image.new(img.mode, img.size)
        clean.putdata(list(img.getdata()))
        clean.save(output_path)


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="exif_inspector.py",
        description="قراءة/إزالة بيانات EXIF من الصور.",
    )
    parser.add_argument("file", type=Path, help="ملف الصورة")
    parser.add_argument("--json", action="store_true", help="إخراج JSON")
    parser.add_argument("--strip", type=Path, metavar="OUTPUT",
                        help="حفظ نسخة نظيفة من EXIF في المسار المحدد")
    args = parser.parse_args()

    if not args.file.is_file():
        print(f"[!] الملف غير موجود: {args.file}")
        sys.exit(1)

    try:
        exif = read_exif(args.file)
    except Exception as exc:
        print(f"[!] فشل قراءة الصورة: {exc}")
        sys.exit(1)

    if args.json:
        print(json.dumps(exif, indent=2, ensure_ascii=False))
    else:
        print(f"[*] الملف: {args.file}")
        if exif:
            print(f"[*] وسوم EXIF ({len(exif)}):")
            for k, v in exif.items():
                print(f"    {k}: {v}")
        else:
            print("[*] لا توجد بيانات EXIF.")

    if args.strip:
        try:
            strip_exif(args.file, args.strip)
            print(f"[+] تم حفظ نسخة نظيفة: {args.strip}")
        except Exception as exc:
            print(f"[!] فشل إزالة EXIF: {exc}")
            sys.exit(1)


if __name__ == "__main__":
    main()