#!/usr/bin/env python3
"""
entropy_analyzer.py — حساب إنتروبيا شانون لكشف الملفات المضغوطة/المشفرة/المعبأة.

الإنتروبيا القصوى للبايت = 8.0 (توزيع عشوائي متساوٍ).
- < 5.0  : منخفضة (نص أو بنية منظمة)
- 5.0-7.2: متوسطة (قد تكون مضغوطة جزئياً)
- > 7.2  : عالية جداً (مشفّر/مضغوط/معبّأ — مؤشر في triage)

أمثلة:
    python entropy_analyzer.py suspicious.bin
    python entropy_analyzer.py file.zip --chunk 4096 --json
"""

import argparse
import json
import math
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, List


def shannon_entropy(data: bytes) -> float:
    """حساب إنتروبيا شانون (bits per byte) لسلسلة بايت."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def verdict_for(entropy: float) -> str:
    if entropy >= 7.2:
        return "عالية جداً (مشفّر/مضغوط/معبّأ محتمل)"
    if entropy >= 5.0:
        return "متوسطة (مضغوط جزئياً أو ثنائي)"
    return "منخفضة (نص أو بنية عادية)"


def analyze_file(path: Path, chunk_size: int = 4096) -> Dict:
    if not path.is_file():
        raise FileNotFoundError(f"الملف غير موجود: {path}")

    total_counts: Counter = Counter()
    total_len = 0
    chunk_entropies: List[float] = []

    with path.open("rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            total_counts.update(chunk)
            total_len += len(chunk)
            chunk_entropies.append(shannon_entropy(chunk))

    if total_len:
        overall = -sum((c / total_len) * math.log2(c / total_len)
                       for c in total_counts.values())
    else:
        overall = 0.0

    max_chunk = max(chunk_entropies) if chunk_entropies else 0.0
    avg_chunk = (sum(chunk_entropies) / len(chunk_entropies)
                 if chunk_entropies else 0.0)

    return {
        "file": str(path),
        "size_bytes": total_len,
        "chunk_size": chunk_size,
        "chunks": len(chunk_entropies),
        "overall_entropy": round(overall, 4),
        "max_chunk_entropy": round(max_chunk, 4),
        "avg_chunk_entropy": round(avg_chunk, 4),
        "verdict": verdict_for(overall),
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="entropy_analyzer.py",
        description="تحليل إنتروبيا الملفات لكشف التشفير/الضغط/التعبئة.",
    )
    parser.add_argument("file", type=Path, help="الملف المراد تحليله")
    parser.add_argument("--chunk", type=int, default=4096,
                        help="حجم القطعة بالبايت (افتراضي: 4096)")
    parser.add_argument("--json", action="store_true", help="إخراج JSON")
    args = parser.parse_args()

    if args.chunk < 256:
        print("[!] حجم القطعة يجب أن يكون 256 بايت على الأقل.")
        sys.exit(1)

    try:
        result = analyze_file(args.file, args.chunk)
    except FileNotFoundError as exc:
        print(f"[!] {exc}")
        sys.exit(1)

    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(f"[*] الملف: {result['file']}")
        print(f"    الحجم: {result['size_bytes']} بايت | القطع: {result['chunks']}")
        print(f"    الإنتروبيا الكلية : {result['overall_entropy']} / 8.0")
        print(f"    أعلى قطعة        : {result['max_chunk_entropy']}")
        print(f"    متوسط القطع      : {result['avg_chunk_entropy']}")
        print(f"    التقييم          : {result['verdict']}")


if __name__ == "__main__":
    main()