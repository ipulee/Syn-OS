"""Unit tests for 32-byte binary IPC framing."""

from __future__ import annotations

import unittest

from syn.ipc import FRAME_SIZE, decode_frame, encode_frame


class TestBinaryIPC(unittest.TestCase):
    """Test suite for compact binary inter-agent messages."""

    def test_encode_decode_roundtrip_32_bytes(self) -> None:
        raw = encode_frame(status=0, intent=42, pointer=1024, tag="auth_ok")
        self.assertEqual(len(raw), FRAME_SIZE)

        parsed = decode_frame(raw)
        self.assertEqual(parsed["status"], 0)
        self.assertEqual(parsed["intent"], 42)
        self.assertEqual(parsed["pointer"], 1024)
        self.assertEqual(parsed["tag"], "auth_ok")

    def test_corrupted_checksum_rejected(self) -> None:
        raw = bytearray(encode_frame(status=1, intent=7, pointer=99, tag="err"))
        raw[10] ^= 0xFF
        with self.assertRaises(ValueError):
            decode_frame(bytes(raw))

    def test_invalid_length_or_magic_rejected(self) -> None:
        with self.assertRaises(ValueError):
            decode_frame(b"short")
        bad = b"NOPE" + encode_frame(0, 1)[4:]
        with self.assertRaises(ValueError):
            decode_frame(bad)


if __name__ == "__main__":
    unittest.main()
