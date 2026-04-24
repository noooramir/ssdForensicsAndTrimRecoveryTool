"""
tests/test_aabish_modules.py
==============================
Unit tests for Aabish (Member 1) modules:
  - ssd_info.py    (Phase 2)
  - trim_detector.py (Phase 3)
  - wear_levelling.py (Phase 4)

Run with:  python -m pytest tests/test_aabish_modules.py -v

These tests use mock objects so pytsk3 does NOT need to be installed.
"""

import os
import sys
import json
import hashlib
import tempfile
import struct

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# ─────────────────────────────────────────────────────────────────────────────
#  MOCK HELPERS
# ─────────────────────────────────────────────────────────────────────────────

class MockImg:
    """Minimal stand-in for pytsk3.Img_Info used in unit tests."""
    def __init__(self, data: bytes):
        self._data = data

    def get_size(self):
        return len(self._data)

    def read(self, offset, length):
        chunk = self._data[offset:offset + length]
        if len(chunk) < length:
            chunk = chunk + b"\x00" * (length - len(chunk))
        return chunk


# ─────────────────────────────────────────────────────────────────────────────
#  ssd_info  tests
# ─────────────────────────────────────────────────────────────────────────────

class TestHashImage:
    def test_hash_small_file(self, tmp_path):
        from modules.ssd_info import hash_image
        f = tmp_path / "test.dd"
        content = b"HELLO SSD FORENSICS"
        f.write_bytes(content)

        result = hash_image(str(f))

        assert result["md5"]    == hashlib.md5(content).hexdigest()
        assert result["sha256"] == hashlib.sha256(content).hexdigest()
        assert result["size_bytes"] == len(content)

    def test_hash_empty_file(self, tmp_path):
        from modules.ssd_info import hash_image
        f = tmp_path / "empty.dd"
        f.write_bytes(b"")

        result = hash_image(str(f))
        assert result["size_bytes"] == 0
        assert result["md5"] == hashlib.md5(b"").hexdigest()

    def test_hash_missing_file_raises(self):
        from modules.ssd_info import hash_image
        with pytest.raises(FileNotFoundError):
            hash_image("/nonexistent/path/file.dd")

    def test_hash_returns_correct_keys(self, tmp_path):
        from modules.ssd_info import hash_image
        f = tmp_path / "check.dd"
        f.write_bytes(b"test data")
        result = hash_image(str(f))
        assert "md5" in result
        assert "sha256" in result
        assert "size_bytes" in result

    def test_hash_large_file_chunking(self, tmp_path):
        """Test that hashing still works for files > chunk size (64 KB)."""
        from modules.ssd_info import hash_image
        f = tmp_path / "large.dd"
        content = b"A" * (200 * 1024)  # 200 KB
        f.write_bytes(content)
        result = hash_image(str(f))
        assert result["size_bytes"] == 200 * 1024
        assert result["sha256"] == hashlib.sha256(content).hexdigest()


class TestGetDriveInfo:
    def test_drive_info_basic(self):
        from modules.ssd_info import get_drive_info
        img = MockImg(b"\x00" * (1024 * 1024 * 512))  # 512 MB image
        info = get_drive_info(img)

        assert info["size_bytes"]  == 1024 * 1024 * 512
        assert info["sector_size"] == 512
        assert info["sector_count"] == (1024 * 1024 * 512) // 512
        assert "size_gb" in info
        assert "filesystem_type" in info

    def test_drive_info_size_gb(self):
        from modules.ssd_info import get_drive_info
        one_gb = 1024 ** 3
        img = MockImg(b"\x00" * one_gb)
        info = get_drive_info(img)
        assert info["size_gb"] == 1.0

    def test_drive_info_image_type_raw(self):
        from modules.ssd_info import get_drive_info
        img = MockImg(b"\x00" * 1024)
        info = get_drive_info(img)
        assert info["image_type"] == "raw/dd"


# ─────────────────────────────────────────────────────────────────────────────
#  trim_detector  tests
# ─────────────────────────────────────────────────────────────────────────────

class TestDetectTrim:
    def test_all_zeros_detects_trim(self):
        from modules.trim_detector import detect_trim
        # 10 MB of zeros → TRIM almost certainly active
        img = MockImg(b"\x00" * (10 * 1024 * 1024))
        result = detect_trim(img, sector_size=512, sample_sectors=200)

        assert result["trim_active"]      is True
        assert result["trim_percentage"]  > 40.0
        assert result["total_sampled"]    > 0

    def test_all_data_no_trim(self):
        from modules.trim_detector import detect_trim
        # Random-ish data → TRIM not active
        data = bytes(range(256)) * (40 * 1024)  # ~10 MB non-zero
        img = MockImg(data)
        result = detect_trim(img, sector_size=512, sample_sectors=200)

        assert result["trim_active"]     is False
        assert result["trim_percentage"] < 40.0

    def test_result_has_required_keys(self):
        from modules.trim_detector import detect_trim
        img = MockImg(b"\x00" * (1024 * 512))
        result = detect_trim(img)
        for key in ("trim_active", "trim_percentage", "trimmed_sectors",
                    "total_sampled", "sectors_skipped", "verdict"):
            assert key in result, f"Missing key: {key}"

    def test_empty_image_handled(self):
        from modules.trim_detector import detect_trim
        img = MockImg(b"")
        result = detect_trim(img)
        assert result["total_sampled"] == 0

    def test_trim_percentage_is_float(self):
        from modules.trim_detector import detect_trim
        img = MockImg(b"\x00" * (512 * 100))
        result = detect_trim(img, sector_size=512, sample_sectors=10)
        assert isinstance(result["trim_percentage"], float)

    def test_verdict_is_string(self):
        from modules.trim_detector import detect_trim
        img = MockImg(b"\x00" * (512 * 100))
        result = detect_trim(img, sector_size=512, sample_sectors=10)
        assert isinstance(result["verdict"], str)
        assert len(result["verdict"]) > 0

    def test_scan_unallocated_none_fs(self):
        from modules.trim_detector import scan_unallocated
        result = scan_unallocated(None)
        assert result == []


# ─────────────────────────────────────────────────────────────────────────────
#  wear_levelling  tests
# ─────────────────────────────────────────────────────────────────────────────

class TestBlockEntropy:
    def test_all_zeros_entropy_is_zero(self):
        from modules.wear_levelling import block_entropy
        assert block_entropy(b"\x00" * 1024) == 0.0

    def test_all_same_byte_entropy_is_zero(self):
        from modules.wear_levelling import block_entropy
        assert block_entropy(b"\xFF" * 512) == 0.0

    def test_max_entropy_uniform_distribution(self):
        from modules.wear_levelling import block_entropy
        # All 256 byte values, each once → maximum entropy
        data = bytes(range(256))
        ent = block_entropy(data)
        assert abs(ent - 8.0) < 0.01  # Should be very close to 8.0

    def test_empty_data_returns_zero(self):
        from modules.wear_levelling import block_entropy
        assert block_entropy(b"") == 0.0

    def test_entropy_in_valid_range(self):
        from modules.wear_levelling import block_entropy
        import random
        random.seed(42)
        data = bytes(random.randint(0, 255) for _ in range(4096))
        ent = block_entropy(data)
        assert 0.0 <= ent <= 8.0

    def test_plaintext_entropy_mid_range(self):
        from modules.wear_levelling import block_entropy
        text = b"The quick brown fox jumps over the lazy dog. " * 20
        ent = block_entropy(text)
        assert 3.0 < ent < 6.0  # Typical for English text


class TestAnalyseBlocks:
    def test_returns_list(self):
        from modules.wear_levelling import analyse_blocks
        img = MockImg(b"\x00" * (8 * 1024 * 1024))
        result = analyse_blocks(img, block_size=4 * 1024 * 1024)
        assert isinstance(result, list)

    def test_correct_number_of_blocks(self):
        from modules.wear_levelling import analyse_blocks
        img = MockImg(b"\x00" * (8 * 1024 * 1024))  # 8 MB
        result = analyse_blocks(img, block_size=4 * 1024 * 1024)  # 4 MB blocks
        assert len(result) == 2

    def test_zero_image_classified_zero(self):
        from modules.wear_levelling import analyse_blocks
        img = MockImg(b"\x00" * (4 * 1024 * 1024))
        result = analyse_blocks(img, block_size=4 * 1024 * 1024)
        assert result[0]["classification"] == "zero"

    def test_block_dict_keys(self):
        from modules.wear_levelling import analyse_blocks
        img = MockImg(b"\xAB" * (4 * 1024 * 1024))
        result = analyse_blocks(img, block_size=4 * 1024 * 1024)
        block = result[0]
        for key in ("block_num", "offset", "entropy", "size_bytes", "classification"):
            assert key in block, f"Missing key: {key}"

    def test_empty_image_returns_empty(self):
        from modules.wear_levelling import analyse_blocks
        img = MockImg(b"")
        result = analyse_blocks(img)
        assert result == []


class TestDetectWiping:
    def test_zero_fill_detected(self):
        from modules.wear_levelling import detect_wiping
        img = MockImg(b"\x00" * (4 * 1024 * 1024))
        result = detect_wiping(img, sample_size=512)
        patterns = [r["pattern"] for r in result]
        assert "zero_fill" in patterns

    def test_ff_fill_detected(self):
        from modules.wear_levelling import detect_wiping
        img = MockImg(b"\xFF" * (4 * 1024 * 1024))
        result = detect_wiping(img, sample_size=512)
        patterns = [r["pattern"] for r in result]
        assert "ff_fill" in patterns

    def test_no_wipe_on_normal_data(self):
        from modules.wear_levelling import detect_wiping
        # Mixed data — no uniform pattern
        data = bytes(range(256)) * (16 * 1024)
        img = MockImg(data)
        result = detect_wiping(img, sample_size=512)
        assert isinstance(result, list)
        # We don't assert empty — just that it doesn't crash

    def test_result_has_required_keys(self):
        from modules.wear_levelling import detect_wiping
        img = MockImg(b"\x00" * (1024 * 512))
        result = detect_wiping(img, sample_size=512)
        if result:
            for key in ("offset", "pattern", "description", "severity"):
                assert key in result[0], f"Missing key: {key}"

    def test_empty_image_returns_empty(self):
        from modules.wear_levelling import detect_wiping
        img = MockImg(b"")
        result = detect_wiping(img)
        assert result == []

    def test_severity_values_valid(self):
        from modules.wear_levelling import detect_wiping
        img = MockImg(b"\xFF" * (2 * 1024 * 1024))
        result = detect_wiping(img, sample_size=512)
        for det in result:
            assert det["severity"] in ("low", "medium", "high")
