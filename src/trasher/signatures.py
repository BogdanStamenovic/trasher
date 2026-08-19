"""File-signature ("magic bytes") registry used by the carver.

Each :class:`Signature` describes how to recognise the start (and, where
possible, the end) of a file type purely from its raw bytes -- no filesystem
metadata involved.  This is what makes carving work on deleted files: the
directory entry is gone, but the bytes of the file body are often still
sitting in unallocated space, and they still start with the same magic
number they always did.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

__all__ = ["HEADER_WINDOW", "SIGNATURES", "Signature", "lookup"]

# How many bytes from the start of a candidate hit are handed to a
# signature's ``sizer``. Every sizer below needs far less than this.
HEADER_WINDOW = 64


@dataclass(frozen=True)
class Signature:
    """Description of a single carvable file type.

    Attributes:
        name: Short identifier used on the CLI (``--types jpg,png``).
        ext: File extension used when writing carved output.
        header: The magic bytes that mark the start of a file of this type.
        footer: Trailing magic bytes that mark (approximately) the end of a
            file of this type, or ``None`` if this format has no reliable
            footer and must instead be bounded by ``max_size``.
        max_size: Upper bound, in bytes, on how far to search for the
            footer (or, if there is no footer, how much data to carve).
            This keeps a single false-positive header match from causing an
            unbounded read.
        footer_slack: Extra bytes to include *after* the matched footer
            bytes, for formats where the footer signature is followed by a
            fixed-size trailer that is still part of the file (e.g. a CRC).
        description: Human readable blurb shown by ``trasher types``.
        header_offset: How many bytes *before* the matched header pattern
            the real start of the file is. Zero for the common case where
            the magic bytes are the first bytes of the file. Non-zero for
            formats such as MP4/ISO-BMFF where the identifying magic
            (``ftyp``) sits a few bytes into the first box rather than at
            offset zero.
        sizer: Optional validator/length-decoder for formats that record
            their own size in the header. It receives up to
            :data:`HEADER_WINDOW` bytes starting at the candidate hit and
            returns:

            * a positive ``int`` -- the exact file length, used as-is;
            * ``0`` -- "cannot tell from the header", fall back to the
              normal footer/``max_size`` bounding;
            * ``None`` -- reject this hit as a false positive.

            This matters most for short headers such as BMP's two-byte
            ``BM``, which otherwise matches random data roughly once every
            64 KiB and would bury real results on a large disk.
    """

    name: str
    ext: str
    header: bytes
    footer: bytes | None
    max_size: int
    footer_slack: int = 0
    description: str = ""
    header_offset: int = 0
    sizer: Callable[[bytes], int | None] | None = None

    def __post_init__(self) -> None:
        if not self.header:
            raise ValueError(f"signature {self.name!r} must have a non-empty header")
        if self.max_size <= 0:
            raise ValueError(f"signature {self.name!r} must have a positive max_size")
        if self.header_offset < 0:
            raise ValueError(f"signature {self.name!r} must have header_offset >= 0")
        if self.header_offset >= len(self.header) + self.max_size:
            raise ValueError(f"signature {self.name!r} has a header_offset larger than max_size")



# --- Header validators -------------------------------------------------
#
# Formats whose header records the file's own length let us do two useful
# things at once: reject random-data false positives, and carve the exact
# number of bytes instead of padding out to max_size.

_BMP_DIB_HEADER_SIZES = frozenset({12, 40, 52, 56, 64, 108, 124})


def _bmp_sizer(buf: bytes) -> int | None:
    """Decode a BMP file header, rejecting anything that isn't really a BMP.

    ``BM`` is only two bytes, so on random data it matches about once every
    64 KiB. The rest of the 14-byte file header plus the DIB header size is
    highly constrained, which filters essentially all of that noise out.
    """
    if len(buf) < 18:
        return None
    size = int.from_bytes(buf[2:6], "little")
    reserved = buf[6:10]
    pixel_offset = int.from_bytes(buf[10:14], "little")
    dib_header_size = int.from_bytes(buf[14:18], "little")
    if reserved != b"\x00\x00\x00\x00":
        return None
    if dib_header_size not in _BMP_DIB_HEADER_SIZES:
        return None
    # Pixel data must start after both headers and within the file.
    if not 14 + dib_header_size <= pixel_offset < size:
        return None
    if size < 26:
        return None
    return size


def _sqlite_sizer(buf: bytes) -> int | None:
    """Decode a SQLite database header to get its exact byte length.

    The header stores the page size and the page count, so a carved
    database can be cut to exactly the right length instead of running on
    to ``max_size``.
    """
    if len(buf) < 32:
        return None
    raw_page_size = int.from_bytes(buf[16:18], "big")
    # 1 is a stand-in for 65536, which does not fit in the 16-bit field.
    page_size = 65536 if raw_page_size == 1 else raw_page_size
    if page_size < 512 or page_size > 65536 or page_size & (page_size - 1):
        return None
    if buf[18] not in (1, 2) or buf[19] not in (1, 2):
        return None
    page_count = int.from_bytes(buf[28:32], "big")
    if page_count == 0:
        # Written by very old SQLite versions; the count is not trustworthy,
        # so fall back to the default bounding rather than guessing.
        return 0
    return page_size * page_count


_MiB = 1 << 20

_SIGNATURE_LIST: list[Signature] = [
    Signature(
        name="jpg",
        ext="jpg",
        header=b"\xff\xd8\xff",
        footer=b"\xff\xd9",
        max_size=50 * _MiB,
        description="JPEG image",
    ),
    Signature(
        name="png",
        ext="png",
        header=b"\x89PNG\r\n\x1a\n",
        footer=b"IEND",
        footer_slack=4,  # 4-byte CRC32 that follows the IEND chunk type
        max_size=50 * _MiB,
        description="PNG image",
    ),
    Signature(
        name="gif87a",
        ext="gif",
        header=b"GIF87a",
        footer=b"\x00\x3b",
        max_size=50 * _MiB,
        description="GIF image (87a)",
    ),
    Signature(
        name="gif89a",
        ext="gif",
        header=b"GIF89a",
        footer=b"\x00\x3b",
        max_size=50 * _MiB,
        description="GIF image (89a)",
    ),
    Signature(
        name="bmp",
        ext="bmp",
        header=b"BM",
        footer=None,
        max_size=50 * _MiB,
        sizer=_bmp_sizer,
        description="Windows bitmap image (header-validated; exact size)",
    ),
    Signature(
        name="pdf",
        ext="pdf",
        header=b"%PDF-",
        footer=b"%%EOF",
        footer_slack=2,  # trailing EOL after %%EOF
        max_size=200 * _MiB,
        description="PDF document",
    ),
    Signature(
        name="zip",
        ext="zip",
        header=b"PK\x03\x04",
        footer=b"PK\x05\x06",
        # Fixed portion of the End Of Central Directory record that follows
        # the signature (18 bytes); the variable-length comment field is
        # deliberately not accounted for.
        footer_slack=18,
        max_size=500 * _MiB,
        description="ZIP archive (also .docx/.xlsx/.jar/... containers)",
    ),
    Signature(
        name="gzip",
        ext="gz",
        header=b"\x1f\x8b\x08",
        footer=None,
        max_size=500 * _MiB,
        description="gzip compressed data (no reliable footer magic)",
    ),
    Signature(
        name="7z",
        ext="7z",
        header=b"7z\xbc\xaf\x27\x1c",
        footer=None,
        max_size=500 * _MiB,
        description="7-Zip archive (no reliable footer magic)",
    ),
    Signature(
        name="rar",
        ext="rar",
        header=b"Rar!\x1a\x07\x00",
        footer=None,
        max_size=500 * _MiB,
        description="RAR archive, RAR4 (no reliable footer magic)",
    ),
    Signature(
        name="sqlite",
        ext="sqlite",
        header=b"SQLite format 3\x00",
        footer=None,
        max_size=200 * _MiB,
        sizer=_sqlite_sizer,
        description="SQLite database (exact size from page_size x page_count)",
    ),
    Signature(
        name="mp3",
        ext="mp3",
        header=b"ID3",
        footer=None,
        max_size=200 * _MiB,
        description="MP3 audio with ID3 tag (no reliable footer magic)",
    ),
    Signature(
        name="wav",
        ext="wav",
        header=b"RIFF",
        footer=None,
        max_size=500 * _MiB,
        description="RIFF container, matched as WAV heuristic (also matches AVI/WEBP/etc.)",
    ),
    Signature(
        name="mp4",
        ext="mp4",
        # ISO-BMFF files start with a 4-byte box size followed by the box
        # type "ftyp" at offset 4 -- there is no fixed magic at offset 0.
        # We search for the "ftyp" box type itself and use header_offset to
        # walk the reported hit offset back to the true start of the file
        # (the box-size field).
        header=b"ftyp",
        header_offset=4,
        footer=None,
        max_size=500 * _MiB,
        description="MP4/ISO-BMFF media (magic is at offset 4, handled via header_offset)",
    ),
    Signature(
        name="elf",
        ext="elf",
        header=b"\x7fELF",
        footer=None,
        max_size=500 * _MiB,
        description="ELF executable/object (no reliable footer magic)",
    ),
    Signature(
        name="ole2",
        ext="doc",
        header=b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
        footer=None,
        max_size=200 * _MiB,
        description="OLE2/CFBF compound file (legacy .doc/.xls/.ppt)",
    ),
]

SIGNATURES: dict[str, Signature] = {sig.name: sig for sig in _SIGNATURE_LIST}


def lookup(names: list[str]) -> list[Signature]:
    """Resolve a list of signature names to :class:`Signature` objects.

    Raises:
        ValueError: if any name is not a known signature, naming the
            offending value and listing the valid choices.
    """
    result: list[Signature] = []
    unknown: list[str] = []
    for name in names:
        sig = SIGNATURES.get(name)
        if sig is None:
            unknown.append(name)
        else:
            result.append(sig)
    if unknown:
        valid = ", ".join(sorted(SIGNATURES))
        bad = ", ".join(unknown)
        raise ValueError(f"unknown signature type(s): {bad}. Valid types are: {valid}")
    return result
