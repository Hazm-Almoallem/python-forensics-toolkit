[![CI](https://github.com/Hazm-Almoallem/python-forensics-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/Hazm-Almoallem/python-forensics-toolkit/actions/workflows/ci.yml)

**Languages:** [English](README.md) | [العربية](README.ar.md)

# Python Forensics Toolkit

A collection of beginner-friendly Python CLI tools for digital forensics,
incident triage, and IOC analysis. All tools run locally and offline.

> Built as a learning portfolio project. Use responsibly.

## Tools

| Tool | File | Purpose |
|---|---|---|
| Hash Verifier | `hash_verifier.py` | Compute MD5/SHA1/SHA256/SHA512 and verify file integrity (timing-safe) |
| Entropy Analyzer | `entropy_analyzer.py` | Shannon entropy per file/chunk to spot encrypted/packed content |
| Encoding Toolkit | `encoding_toolkit.py` | Base64 / Hex / URL / ROT13 + JWT header & payload decoder |
| Log Triage | `log_triage.py` | Offline analysis of web/auth logs (failed logins, 4xx/5xx, top paths) |
| IOC Extractor | `ioc_extractor.py` | Extract IPv4, URLs, domains, MD5/SHA1/SHA256 with optional defang |
| EXIF Inspector | `exif_inspector.py` | Read EXIF metadata from images and strip it for privacy |

## Quick Start

```bash
git clone https://github.com/Hazm-Almoallem/python-forensics-toolkit.git
cd python-forensics-toolkit
pip install -r requirements.txt

# Try the tools:
python hash_verifier.py file.bin
python entropy_analyzer.py suspicious.bin
python encoding_toolkit.py b64-encode "hello"
python log_triage.py access.log --threshold 5
python ioc_extractor.py report.txt --defang --json
python exif_inspector.py photo.jpg --strip clean.jpg
```

## Requirements

- Python 3.9+
- `Pillow` (only for `exif_inspector.py`)

```bash
pip install -r requirements.txt
```

## Usage

### 1. Hash Verifier
```bash
python hash_verifier.py notes.txt
python hash_verifier.py notes.txt --algo sha256 --expected <hex>
```

### 2. Entropy Analyzer
```bash
python entropy_analyzer.py suspicious.bin
python entropy_analyzer.py file.zip --chunk 4096 --json
```

### 3. Encoding Toolkit
```bash
python encoding_toolkit.py b64-encode "hello world"
python encoding_toolkit.py b64-decode "aGVsbG8gd29ybGQ="
python encoding_toolkit.py hex-encode "abc"
python encoding_toolkit.py rot13 "uryyb"
python encoding_toolkit.py jwt-decode "eyJhbGciOi..."
```

### 4. Log Triage
```bash
python log_triage.py access.log
python log_triage.py auth.log --threshold 3 --json
```

### 5. IOC Extractor
```bash
python ioc_extractor.py report.txt
python ioc_extractor.py report.txt --defang --json
```

### 6. EXIF Inspector
```bash
python exif_inspector.py photo.jpg
python exif_inspector.py photo.jpg --json
python exif_inspector.py photo.jpg --strip clean.jpg
```

## Security Notes

- All tools are **offline** and defensive/educational.
- `encoding_toolkit.py jwt-decode` decodes header/payload **without verifying signatures** — for analysis only.
- `log_triage.py` and `ioc_extractor.py` use heuristics; always verify results.
- `exif_inspector.py --strip` recreates the image to drop metadata; verify output before sharing.
- **No secrets or credentials** are stored by these tools.

## Skills Demonstrated

Python · CLI design (`argparse`) · Hashing (`hashlib`, `hmac.compare_digest`) ·
Information theory (Shannon entropy) · Encoding/JWT (`base64`, `json`) ·
Log parsing (Regex, `collections.Counter`) · IOC extraction & defanging ·
Image metadata (`Pillow` EXIF) · Unit testing (`pytest`) · CI (GitHub Actions)

## License

MIT — see [LICENSE](LICENSE).