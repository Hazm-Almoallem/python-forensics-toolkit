[![CI](https://github.com/Hazm-Almoallem/python-forensics-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/Hazm-Almoallem/python-forensics-toolkit/actions/workflows/ci.yml)

**اللغات:** [English](README.md) | [العربية](README.ar.md)

# صندوق أدوات التحليل الجنائي الرقمي بلغة بايثون

مجموعة أدوات سطر أوامر بلغة بايثون للتحليل الجنائي الرقمي، فحص الحوادث،
واستخراج مؤشرات الاختراق (IOCs). جميع الأدوات تعمل محلياً ودون اتصال.

> مشروع تعليمي لبناء معرض الأعمال. استخدمه بمسؤولية.

## الأدوات

| الأداة | الملف | الغرض |
|---|---|---|
| فاحص البصمات | `hash_verifier.py` | حساب MD5/SHA1/SHA256/SHA512 والتحقق من سلامة الملف بمقارنة آمنة |
| محلل الإنتروبيا | `entropy_analyzer.py` | حساب إنتروبيا شانون لكشف الملفات المضغوطة/المشفرة/المعبأة |
| صندوق الترميزات | `encoding_toolkit.py` | Base64 / Hex / URL / ROT13 + فك JWT (Header & Payload) |
| تحليل السجلات | `log_triage.py` | تحليل إرشادي لسجلات الويب/المصادقة (محاولات فاشلة، 4xx/5xx، أكثر المسارات) |
| مستخرج المؤشرات | `ioc_extractor.py` | استخراج IPv4 و URLs ونطاقات وبصمات مع خيار Defang |
| مفتش EXIF | `exif_inspector.py` | قراءة بيانات EXIF من الصور + إزالتها لحماية الخصوصية |

## تجربة سريعة (Quick Start)

```bash
git clone https://github.com/Hazm-Almoallem/python-forensics-toolkit.git
cd python-forensics-toolkit
pip install -r requirements.txt

# جرّب الأدوات:
python hash_verifier.py file.bin
python entropy_analyzer.py suspicious.bin
python encoding_toolkit.py b64-encode "hello"
python log_triage.py access.log --threshold 5
python ioc_extractor.py report.txt --defang --json
python exif_inspector.py photo.jpg --strip clean.jpg
```

## المتطلبات

- Python 3.9 أو أحدث
- مكتبة `Pillow` (فقط لملف `exif_inspector.py`)

```bash
pip install -r requirements.txt
```

## طريقة الاستخدام

### 1. فاحص البصمات
```bash
python hash_verifier.py notes.txt
python hash_verifier.py notes.txt --algo sha256 --expected <hex>
```

### 2. محلل الإنتروبيا
```bash
python entropy_analyzer.py suspicious.bin
python entropy_analyzer.py file.zip --chunk 4096 --json
```

### 3. صندوق الترميزات
```bash
python encoding_toolkit.py b64-encode "hello world"
python encoding_toolkit.py b64-decode "aGVsbG8gd29ybGQ="
python encoding_toolkit.py hex-encode "abc"
python encoding_toolkit.py rot13 "uryyb"
python encoding_toolkit.py jwt-decode "eyJhbGciOi..."
```

### 4. تحليل السجلات
```bash
python log_triage.py access.log
python log_triage.py auth.log --threshold 3 --json
```

### 5. مستخرج المؤشرات
```bash
python ioc_extractor.py report.txt
python ioc_extractor.py report.txt --defang --json
```

### 6. مفتش EXIF
```bash
python exif_inspector.py photo.jpg
python exif_inspector.py photo.jpg --json
python exif_inspector.py photo.jpg --strip clean.jpg
```

## ملاحظات أمنية

- جميع الأدوات **تعمل محلياً ودون اتصال** ولأغراض دفاعية/تعليمية.
- `encoding_toolkit.py jwt-decode` يفك Header/Payload **دون التحقق من التوقيع** — للتحليل فقط.
- `log_triage.py` و`ioc_extractor.py` يعتمدان على إرشادات (Heuristics)؛ تحقق دائماً من النتائج.
- `exif_inspector.py --strip` يعيد إنشاء الصورة لإسقاط البيانات الوصفية؛ راجع الناتج قبل المشاركة.
- **لا تُخزَّن أي أسرار أو بيانات اعتماد** بواسطة هذه الأدوات.

## المهارات الموضحة في المشروع

Python · تصميم أدوات سطر الأوامر (`argparse`) · التجزئة (`hashlib` و`hmac.compare_digest`) ·
نظرية المعلومات (إنتروبيا شانون) · الترميز/JWT (`base64` و`json`) ·
تحليل السجلات (Regex و`collections.Counter`) · استخراج IOCs و Defang ·
بيانات الصور (`Pillow` EXIF) · اختبارات (`pytest`) · CI (GitHub Actions)

## الترخيص

MIT — راجع [LICENSE](LICENSE).