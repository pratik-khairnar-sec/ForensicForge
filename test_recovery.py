import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import ForensicForge as ff


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "sample.bin"
        self.seen = set()

    def save(self, data):
        return ff.save_dedup(str(self.path), data, self.seen)

    def test_collision_preserves_both_files(self):
        self.path.write_bytes(b"original")
        self.assertTrue(self.save(b"new"))
        self.assertEqual(self.path.read_bytes(), b"original")
        self.assertEqual(self.path.with_name("sample_1.bin").read_bytes(), b"new")

    def test_repeat_content(self):
        self.assertTrue(self.save(b"data"))
        self.assertFalse(self.save(b"data"))

    def test_retry_after_open_failure(self):
        with patch("builtins.open", side_effect=PermissionError):
            with self.assertRaises(PermissionError):
                self.save(b"data")
        self.assertTrue(self.save(b"data"))

    def test_unaligned_position(self):
        self.path.write_bytes(bytes(range(256)) * 4)
        with self.path.open("rb", buffering=0) as f:
            f.seek(23)
            self.assertEqual(ff.read_at(f.fileno(), 511, 2), bytes([255, 0]))
            self.assertEqual(f.tell(), 23)

    def test_invalid_sizes(self):
        for size in (-1, 0, 128 * 1024**2 + 1):
            with patch.object(ff.os, "lseek", side_effect=AssertionError):
                self.assertEqual(ff.read_at(-1, 0, size), b"")
