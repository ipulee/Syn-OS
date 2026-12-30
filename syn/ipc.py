"""Compact 32-byte binary IPC framing for agent-to-agent communication."""

from __future__ import annotations

import struct
from typing import Any
import zlib

MAGIC = b"SYNO"
VERSION = 1
FRAME_STRUCT = struct.Struct("!4sBBHI16sI")
FRAME_SIZE = FRAME_STRUCT.size  # 32 bytes


def encode_frame(
    status: int,
    intent: int,
    pointer: int = 0,
    tag: str = "",
) -> bytes:
    """Pack an agent signal into a checksummed 32-byte binary frame."""
    if not (0 <= status <= 0xFF):
        raise ValueError("IPC 'status' must be between 0 and 255.")
    if not (0 <= intent <= 0xFFFF):
        raise ValueError("IPC 'intent' must be between 0 and 65535.")
    if not (0 <= pointer <= 0xFFFFFFFF):
        raise ValueError("IPC 'pointer' must be between 0 and 4294967295.")

    raw_tag = tag.encode("utf-8")[:16].ljust(16, b"\x00")
    header = struct.pack("!4sBBHI16s", MAGIC, VERSION, status, intent, pointer, raw_tag)
    checksum = zlib.crc32(header) & 0xFFFFFFFF
    return FRAME_STRUCT.pack(MAGIC, VERSION, status, intent, pointer, raw_tag, checksum)


def decode_frame(data: bytes) -> dict[str, Any]:
    """Unpack and verify a 32-byte binary IPC frame."""
    if not isinstance(data, (bytes, bytearray)) or len(data) != FRAME_SIZE:
        raise ValueError(f"IPC frame must be exactly {FRAME_SIZE} bytes.")

    magic, version, status, intent, pointer, raw_tag, checksum = FRAME_STRUCT.unpack(data)
    if magic != MAGIC:
        raise ValueError("Invalid IPC frame magic header.")
    if version != VERSION:
        raise ValueError(f"Unsupported IPC frame version: {version}")

    expected_crc = zlib.crc32(bytes(data[:28])) & 0xFFFFFFFF
    if checksum != expected_crc:
        raise ValueError("IPC frame checksum mismatch.")

    return {
        "version": version,
        "status": status,
        "intent": intent,
        "pointer": pointer,
        "tag": raw_tag.rstrip(b"\x00").decode("utf-8", errors="replace"),
        "size": FRAME_SIZE,
    }
