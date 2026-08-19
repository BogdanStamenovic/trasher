"""Shared fixtures and helpers for building synthetic disk images."""

from __future__ import annotations

import random
from pathlib import Path

import pytest

# Small, self-contained sample byte sequences for a few well-known formats.
# These are hand-built to be minimal-but-valid enough for signature
# scanning purposes -- they don't need to be renderable images.

JPEG_BYTES = b"\xff\xd8\xff\xe0\x00\x10JFIF" + b"\x00" * 20 + b"\xff\xd9"

PNG_BYTES = (
    b"\x89PNG\r\n\x1a\n"
    + b"\x00\x00\x00\rIHDR" + b"\x00" * 13 + b"\x00\x00\x00\x00"  # fake IHDR chunk + crc
    + b"\x00\x00\x00\x00IEND\xae\x42\x60\x82"  # IEND chunk + real CRC of "IEND"
)

PDF_BYTES = b"%PDF-1.4\n" + b"1 0 obj\n<< >>\nendobj\n" * 2 + b"%%EOF\r\n"

ZIP_BYTES = (
    b"PK\x03\x04" + b"\x00" * 26 + b"hello.txt" + b"hello world"
    + b"PK\x05\x06" + b"\x00" * 18
)


@pytest.fixture()
def rng() -> random.Random:
    return random.Random(1234567)


def filler(rng: random.Random, n: int) -> bytes:
    """Random filler bytes standing in for "unrelated disk content"."""
    return bytes(rng.getrandbits(8) for _ in range(n))


def build_image(path: Path, rng: random.Random, layout: list[bytes | int]) -> list[int]:
    """Write `layout` pieces sequentially to `path`.

    Each element is either a `bytes` blob to write verbatim, or an `int`
    meaning "write this many random filler bytes". Returns the absolute
    offset at which each `bytes` element started, in order.
    """
    offsets: list[int] = []
    pos = 0
    with open(path, "wb") as f:
        for piece in layout:
            if isinstance(piece, int):
                data = filler(rng, piece)
                f.write(data)
                pos += len(data)
            else:
                offsets.append(pos)
                f.write(piece)
                pos += len(piece)
    return offsets
