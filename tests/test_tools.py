"""Unit tests for the Python Forensics Toolkit."""

import json
import sys
from pathlib import Path

import pytest
from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import encoding_toolkit as enc  # noqa: E402
import entropy_analyzer as ent  # noqa: E402
import exif_inspector as exif_mod  # noqa: E402
import hash_verifier as hv  # noqa: E402
import ioc_extractor as ioc  # noqa: E402
import log_triage as lt  # noqa: E402


# ---------------------- hash_verifier ----------------------

class TestHashVerifier:
    def test_compute_known_hashes(self, tmp_path):
        f = tmp_path / "sample.txt"
        f.write_bytes(b"hello")
        hashes = hv.compute_hashes(f)
        assert hashes["md5"] == "5d41402abc4b2a76b9719d911017c592"
        assert hashes["sha256"] == (
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        )

    def test_verify_valid_and_invalid(self, tmp_path):
        f = tmp_path / "sample.txt"
        f.write_bytes(b"hello")
        assert hv.verify_hash(f, "sha256",
                              "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824") is True
        assert hv.verify_hash(f, "sha256", "0" * 64) is False

    def test_unsupported_algo_raises(self, tmp_path):
        f = tmp_path / "x.bin"
        f.write_bytes(b"x")
        with pytest.raises(ValueError):
            hv.verify_hash(f, "sha3", "00")


# ---------------------- entropy_analyzer ----------------------

class TestEntropy:
    def test_zero_entropy(self):
        assert ent.shannon_entropy(b"\x00" * 1024) == 0.0

    def test_max_entropy_single_of_each(self):
        data = bytes(range(256))
        assert abs(ent.shannon_entropy(data) - 8.0) < 0.01

    def test_text_is_low_entropy(self):
        text = ("hello world " * 200).encode()
        assert ent.shannon_entropy(text) < 5.0

    def test_analyze_file(self, tmp_path):
        f = tmp_path / "random.bin"
        f.write_bytes(bytes(range(256)) * 8)
        result = ent.analyze_file(f, chunk_size=1024)
        assert result["overall_entropy"] == 8.0
        assert "عالية" in result["verdict"]


# ---------------------- encoding_toolkit ----------------------

class TestEncoding:
    def test_b64_roundtrip(self):
        assert enc.b64_decode(enc.b64_encode("مرحبا Hazm")) == "مرحبا Hazm"

    def test_hex_roundtrip(self):
        assert enc.hex_decode(enc.hex_encode("abc")) == "abc"

    def test_url_roundtrip(self):
        assert enc.url_decode(enc.url_encode("hello world/!")) == "hello world/!"

    def test_rot13(self):
        assert enc.rot13("uryyb") == "hello"

    def test_jwt_decode_sample(self):
        # token صالح البنية (لا تحقق من التوقيع)
        token = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiIxMjMiLCJuYW1lIjoiSGF6bSJ9."
            "signature"
        )
        out = enc.jwt_decode(token)
        assert out["header"]["alg"] == "HS256"
        assert out["payload"]["name"] == "Hazm"
        assert out["signature_present"] is True

    def test_jwt_invalid_raises(self):
        with pytest.raises(ValueError):
            enc.jwt_decode("not-a-jwt")


# ---------------------- log_triage ----------------------

class TestLogTriage:
    def test_web_log_analysis(self):
        lines = [
            '1.2.3.4 - - [01/Jan/2026] "GET /login HTTP/1.1" 401 0',
            '1.2.3.4 - - [01/Jan/2026] "GET /login HTTP/1.1" 401 0',
            '1.2.3.4 - - [01/Jan/2026] "GET /admin HTTP/1.1" 403 0',
            '5.6.7.8 - - [01/Jan/2026] "GET / HTTP/1.1" 200 100',
        ]
        res = lt.analyze_lines(lines, threshold=2)
        assert res["total_lines"] == 4
        assert res["status_counts"]["401"] == 2
        assert res["failed_by_ip"]["1.2.3.4"] == 3
        assert "1.2.3.4" in res["suspicious_ips"]

    def test_auth_log_analysis(self):
        lines = [
            "Jan 1 host sshd[1]: Failed password for root from 9.9.9.9 port 22",
            "Jan 1 host sshd[2]: Failed password for root from 9.9.9.9 port 22",
            "Jan 1 host sshd[3]: Accepted password for hazm from 8.8.8.8 port 22",
        ]
        res = lt.analyze_lines(lines, threshold=2)
        assert res["failed_by_ip"]["9.9.9.9"] == 2
        assert "9.9.9.9" in res["suspicious_ips"]


# ---------------------- ioc_extractor ----------------------

class TestIOC:
    def test_extract_all(self):
        text = (
            "Server 192.168.1.10 contacted evil.example.com "
            "and http://bad.example.org/path. "
            "Hash 5d41402abc4b2a76b9719d911017c592 "
            "and 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        )
        res = ioc.extract_iocs(text)
        assert "192.168.1.10" in res["ipv4"]
        assert "evil.example.com" in res["domains"]
        assert "http://bad.example.org/path" in res["urls"]
        assert "5d41402abc4b2a76b9719d911017c592" in res["md5"]
        assert "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824" in res["sha256"]

    def test_defang(self):
        assert ioc.defang("https://evil.com") == "hxxps://evil[.]com"

    def test_invalid_ip_filtered(self):
        res = ioc.extract_iocs("999.999.999.999 8.8.8.8")
        assert "8.8.8.8" in res["ipv4"]
        assert "999.999.999.999" not in res["ipv4"]


# ---------------------- exif_inspector ----------------------

class TestExif:
    def test_read_and_strip_image(self, tmp_path):
        src = tmp_path / "photo.jpg"
        Image.new("RGB", (16, 16), color=(10, 20, 30)).save(src, "JPEG")

        data = exif_mod.read_exif(src)
        assert isinstance(data, dict)

        out = tmp_path / "clean.jpg"
        exif_mod.strip_exif(src, out)
        assert out.exists()
        assert out.stat().st_size > 0
        assert exif_mod.read_exif(out) == {}
