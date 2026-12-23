#!/usr/bin/env python3
"""
log_triage.py — تحليل إرشادي لسجلات الويب/المصادقة لكشف أنماط مشبوهة.

يعمل دون اتصال. يحلل:
- أكثر عناوين IP تكراراً في محاولات فاشلة (401/403 أو "Failed password")
- توزيع أكواد الحالة (status)
- أكثر المسارات طلباً
- حصر المحاولات الفاشلة لكل IP

أمثلة:
    python log_triage.py access.log
    python log_triage.py auth.log --threshold 3 --json
"""

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Dict

# سطر سجل ويب شائع (Combined/Common Log Format)
WEB_LOG_RE = re.compile(
    r'(?P<ip>\d{1,3}(?:\.\d{1,3}){3}).*?'
    r'"(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" '
    r'(?P<status>\d{3})'
)
# سطر مصادقة تقليدي — يستخدم lookaheads ليتجاهل ترتيب ظهور الكلمة المفتاحية والـ IP
AUTH_FAIL_RE = re.compile(
    r'(?=.*(?:Failed password|authentication failure|Invalid user))'
    r'(?=.*(?P<ip>\d{1,3}(?:\.\d{1,3}){3}))',
    re.IGNORECASE,
)


def analyze_lines(lines, threshold: int = 5) -> Dict:
    status_counts: Counter = Counter()
    path_counts: Counter = Counter()
    failed_ips: Counter = Counter()
    total_lines = 0

    for line in lines:
        total_lines += 1
        m = WEB_LOG_RE.search(line)
        if m:
            ip = m.group("ip")
            status = m.group("status")
            path = m.group("path")
            status_counts[status] += 1
            path_counts[path] += 1
            if status in ("401", "403"):
                failed_ips[ip] += 1
            continue

        am = AUTH_FAIL_RE.search(line)
        if am:
            failed_ips[am.group("ip")] += 1

    suspicious = {ip: c for ip, c in failed_ips.items() if c >= threshold}
    return {
        "total_lines": total_lines,
        "status_counts": dict(status_counts.most_common()),
        "top_paths": dict(path_counts.most_common(10)),
        "failed_by_ip": dict(failed_ips.most_common(10)),
        "suspicious_ips": suspicious,
        "threshold": threshold,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="log_triage.py",
        description="تحليل إرشادي لسجلات الويب/المصادقة.",
    )
    parser.add_argument("file", type=Path, help="ملف السجل")
    parser.add_argument("--threshold", type=int, default=5,
                        help="حد اعتبار IP مشبوهاً (افتراضي: 5)")
    parser.add_argument("--json", action="store_true", help="إخراج JSON")
    args = parser.parse_args()

    if not args.file.is_file():
        print(f"[!] الملف غير موجود: {args.file}")
        sys.exit(1)
    if args.threshold < 1:
        print("[!] القيمة يجب أن تكون >= 1.")
        sys.exit(1)

    with args.file.open("r", encoding="utf-8", errors="ignore") as f:
        result = analyze_lines(f, args.threshold)

    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(f"[*] إجمالي الأسطر: {result['total_lines']}")
        print("\n[*] أكواد الحالة:")
        for k, v in result["status_counts"].items():
            print(f"    {k}: {v}")
        print("\n[*] أكثر المسارات:")
        for k, v in result["top_paths"].items():
            print(f"    {k}: {v}")
        print("\n[*] المحاولات الفاشلة لكل IP:")
        for k, v in result["failed_by_ip"].items():
            print(f"    {k}: {v}")
        print(f"\n[*] عناوين مشبوهة (>= {result['threshold']} فشل):")
        if result["suspicious_ips"]:
            for k, v in result["suspicious_ips"].items():
                print(f"    ⚠ {k} ({v} فشل)")
        else:
            print("    لا شيء")


if __name__ == "__main__":
    main()
