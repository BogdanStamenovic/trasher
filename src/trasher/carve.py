"""Core carving engine: scanning a byte stream for signatures and extracting hits.

Nothing in this module prints anything -- it is a library. The CLI (see
``trasher.cli``) is responsible for all user-facing output.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from typing import BinaryIO

from trasher.signatures import HEADER_WINDOW, Signature

__all__ = ["Hit", "OpenedSource", "ProgressCallback", "TrasherError", "extract", "open_source", "scan"]

#: Default chunk size used when streaming through the source (4 MiB).
DEFAULT_CHUNK_SIZE = 1 << 22

#: Progress callback: (bytes_read_so_far, total_bytes_or_None) -> None.
ProgressCallback = Callable[[int, "int | None"], None]


class TrasherError(Exception):
    """Raised for user-facing, expected error conditions (bad path, etc.)."""


@dataclass(frozen=True)
class Hit:
    """A single carved-file candidate found during a scan.

    Attributes:
        offset: Absolute offset, in the source stream, where the file
            begins (already adjusted for any ``Signature.header_offset``).
        signature: The :class:`~trasher.signatures.Signature` that matched.
        length: Number of bytes that make up the recovered file, starting
            at ``offset``.
        truncated: True if no footer was found (or the format has none)
            and ``length`` was instead capped by ``signature.max_size`` or
            by running out of source data.
    """

    offset: int
    signature: Signature
    length: int
    truncated: bool

    @property
    def end(self) -> int:
        """Offset one past the last byte of this hit."""
        return self.offset + self.length


@dataclass(frozen=True)
class OpenedSource:
    """A read-only handle on a scan source, plus its total size in bytes."""

    stream: BinaryIO
    size: int
    path: str
    is_block_device: bool


def _stream_size(stream: BinaryIO) -> int:
    """Determine the size of a seekable stream by seeking to its end."""
    current = stream.tell()
    stream.seek(0, os.SEEK_END)
    size = stream.tell()
    stream.seek(current, os.SEEK_SET)
    return size


def open_source(path: str) -> OpenedSource:
    """Open ``path`` (an image file or a raw block device) read-only.

    The file is never opened for writing and this module never seeks-and-
    writes on it -- carving only ever reads from the source.

    Raises:
        TrasherError: if the path cannot be opened/read, with a hint that
            raw block devices usually require root privileges.
    """
    import stat as stat_module

    try:
        st = os.stat(path)
    except OSError as exc:
        raise TrasherError(f"cannot stat {path!r}: {exc.strerror or exc}") from exc

    is_block_device = stat_module.S_ISBLK(st.st_mode)

    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError as exc:
        hint = ""
        if is_block_device:
            hint = " (raw block devices typically require root privileges)"
        raise TrasherError(f"cannot open {path!r} for reading: {exc.strerror or exc}{hint}") from exc

    try:
        fstat = os.fstat(fd)
        if fstat.st_size > 0:
            size = fstat.st_size
        else:
            # Regular empty files and character/block devices both report
            # st_size == 0 from fstat; for devices we must ask the kernel
            # for the real size via lseek(fd, 0, SEEK_END) instead.
            size = os.lseek(fd, 0, os.SEEK_END)
            os.lseek(fd, 0, os.SEEK_SET)
    except OSError as exc:
        os.close(fd)
        raise TrasherError(f"cannot determine size of {path!r}: {exc.strerror or exc}") from exc

    stream = os.fdopen(fd, "rb")
    return OpenedSource(stream=stream, size=size, path=path, is_block_device=is_block_device)


def _search_footer(
    stream: BinaryIO,
    footer: bytes,
    *,
    search_from: int,
    region_end: int,
    chunk_size: int,
) -> int | None:
    """Search ``stream`` in ``[search_from, region_end)`` for ``footer``.

    Returns the absolute offset one past the end of the matched footer
    bytes, or None if not found. Reads are chunked with the same
    boundary-straddling overlap technique used by :func:`scan`, so a
    footer split across a chunk boundary is still found. The stream's file
    position is left wherever the last read happened to end -- callers
    that continue using the stream afterwards must seek explicitly.
    """
    if search_from >= region_end:
        return None

    overlap = len(footer) - 1
    stream.seek(search_from)
    pos = search_from
    tail = b""

    while pos < region_end:
        to_read = min(chunk_size, region_end - pos)
        chunk = stream.read(to_read)
        if not chunk:
            break
        buffer = tail + chunk
        base = pos - len(tail)

        idx = buffer.find(footer)
        if idx != -1:
            return base + idx + len(footer)

        pos += len(chunk)
        tail = buffer[-overlap:] if overlap > 0 else b""

    return None


def scan(
    stream: BinaryIO,
    signatures: Iterable[Signature],
    *,
    start: int = 0,
    end: int | None = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    limit: int | None = None,
    progress: ProgressCallback | None = None,
    header_end: int | None = None,
) -> Iterator[Hit]:
    """Scan ``stream`` for occurrences of any of ``signatures``.

    Reads the source in ``chunk_size`` chunks, carrying an overlap of
    ``max(len(sig.header) for sig in signatures) - 1`` bytes between
    consecutive chunks so that a header straddling a chunk boundary is
    still matched exactly once.

    The stream is only ever read from -- never written to.

    Args:
        stream: A readable, seekable binary stream (source is read-only).
        signatures: The signatures to look for.
        start: Absolute offset to begin scanning at.
        end: Absolute offset to stop scanning at (exclusive). Defaults to
            the end of the stream.
        chunk_size: Number of bytes to read per I/O call.
        limit: Stop after yielding this many hits.
        progress: Optional callback invoked as ``progress(bytes_read,
            total)`` after each chunk is read.
        header_end: If set, a header match is only accepted when
            ``hit_offset < header_end``; footer searching and length
            bounding still run out to ``end`` as usual. This lets a caller
            scan a bounded region (e.g. a locality-heuristic region from
            ``trasher.locate``) and still find a file whose header starts
            inside that region but whose body runs past it, without
            requiring the header itself to start anywhere in the wider
            range. ``None`` (the default) preserves the original
            behaviour, where ``end`` alone bounds header acceptance.

    Yields:
        Hit objects in ascending offset order.
    """
    sig_list = list(signatures)
    if not sig_list:
        return
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")

    scan_end = end if end is not None else _stream_size(stream)
    if scan_end <= start:
        return

    max_header_len = max(len(sig.header) for sig in sig_list)
    overlap = max_header_len - 1

    stream.seek(start)
    pos = start
    tail = b""
    yielded = 0

    # Headers can only be *accepted* below header_end, so there is no reason to
    # read past it in this loop -- only far enough beyond that a header
    # straddling the boundary is still assembled. Footer searches below do their
    # own bounded seeks out to scan_end and are unaffected. Without this bound a
    # caller scanning many small regions with a generous `end` (as --near does)
    # would read vastly more than the region it actually cares about.
    read_end = scan_end if header_end is None else min(scan_end, header_end + overlap)

    while pos < read_end:
        if limit is not None and yielded >= limit:
            return

        to_read = min(chunk_size, read_end - pos)
        chunk = stream.read(to_read)
        if not chunk:
            break

        buffer = tail + chunk
        base_offset = pos - len(tail)
        is_last_chunk = (pos + len(chunk) >= read_end) or (len(chunk) < to_read)

        # A header match whose start position is within the final `overlap`
        # bytes of this buffer might be a false negative caused by missing
        # trailing bytes (they may belong to the *next* chunk). Rather than
        # risk misjudging it, defer any match starting at or after
        # `accept_upto` to the next iteration, where those same bytes will
        # reappear (as the prepended tail) with more trailing context. The
        # only exception is the final chunk, where there is no "next
        # iteration" left to catch deferred matches, so everything is
        # accepted immediately.
        accept_upto = len(buffer) if is_last_chunk else len(buffer) - overlap

        # Collect matches first so we can process them in ascending offset
        # order regardless of which signature they belong to.
        matches: list[tuple[int, Signature]] = []
        for sig in sig_list:
            search_from = 0
            header = sig.header
            while True:
                idx = buffer.find(header, search_from)
                if idx == -1:
                    break
                if idx < accept_upto:
                    matches.append((base_offset + idx, sig))
                search_from = idx + 1
        matches.sort(key=lambda m: m[0])

        for match_offset, sig in matches:
            if limit is not None and yielded >= limit:
                pos += len(chunk)
                stream.seek(pos)
                return

            hit_offset = match_offset - sig.header_offset
            if hit_offset < start or hit_offset < 0:
                continue
            if header_end is not None and hit_offset >= header_end:
                continue

            region_end = min(hit_offset + sig.max_size, scan_end)

            exact_length: int | None = None
            if sig.sizer is not None:
                stream.seek(hit_offset)
                decoded = sig.sizer(stream.read(HEADER_WINDOW))
                if decoded is None:
                    # Header failed validation: a random-data false positive.
                    continue
                if decoded > 0:
                    exact_length = decoded

            if exact_length is not None:
                # The header told us the real length; trust it over any
                # footer search, but never read past the end of the region.
                length = min(hit_offset + exact_length, scan_end) - hit_offset
                if length <= 0:
                    continue
                yield Hit(
                    offset=hit_offset,
                    signature=sig,
                    length=length,
                    truncated=length < exact_length,
                )
                yielded += 1
                continue

            if sig.footer is not None:
                footer_end = _search_footer(
                    stream,
                    sig.footer,
                    search_from=hit_offset,
                    region_end=region_end,
                    chunk_size=chunk_size,
                )
            else:
                footer_end = None

            if footer_end is not None:
                length = min(footer_end + sig.footer_slack, scan_end) - hit_offset
                truncated = False
            else:
                length = region_end - hit_offset
                truncated = True

            if length <= 0:
                # Degenerate case (shouldn't normally happen); skip rather
                # than yield a nonsensical zero/negative-length hit.
                continue

            yield Hit(offset=hit_offset, signature=sig, length=length, truncated=truncated)
            yielded += 1

        pos += len(chunk)
        # Footer searches above may have moved the stream's read position;
        # restore it so the next chunk read continues where we left off.
        stream.seek(pos)

        if overlap > 0 and not is_last_chunk:
            tail = buffer[-overlap:]
        else:
            tail = b""

        if progress is not None:
            progress(pos - start, scan_end - start)


def extract(stream: BinaryIO, hit: Hit, dest_path: str, *, chunk_size: int = DEFAULT_CHUNK_SIZE) -> None:
    """Copy the byte range described by ``hit`` from ``stream`` to ``dest_path``.

    The destination's parent directory is created if it does not exist.
    Reading is chunked so this is safe to use on very large hits.
    """
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")

    parent = os.path.dirname(dest_path)
    if parent:
        os.makedirs(parent, exist_ok=True)

    stream.seek(hit.offset)
    remaining = hit.length
    with open(dest_path, "wb") as out:
        while remaining > 0:
            to_read = min(chunk_size, remaining)
            chunk = stream.read(to_read)
            if not chunk:
                break
            out.write(chunk)
            remaining -= len(chunk)


def _sysfs_name(major: int, minor: int) -> str | None:
    """Map a (major, minor) device number to its sysfs block-device name."""
    try:
        return os.path.basename(os.readlink(f"/sys/dev/block/{major}:{minor}"))
    except OSError:
        return None


def _expand_ancestors(name: str, seen: set[str], depth: int = 0) -> None:
    """Add ``name`` and every device it is layered on top of into ``seen``.

    Walks two relationships: a partition (``sda2``) up to its whole disk
    (``sda``), and a device-mapper/RAID node (``dm-0``, ``md0``) down to the
    ``slaves`` it is built from. Both matter because carving ``/dev/sda``
    while writing to a filesystem on ``/dev/sda2`` is still writing to the
    disk you are reading.
    """
    if name in seen or depth > 8:
        return
    seen.add(name)
    base = f"/sys/class/block/{name}"
    if os.path.exists(f"{base}/partition"):
        parent = os.path.basename(os.path.dirname(os.path.realpath(base)))
        if parent and parent != name:
            _expand_ancestors(parent, seen, depth + 1)
    try:
        slaves = os.listdir(f"{base}/slaves")
    except OSError:
        slaves = []
    for slave in slaves:
        _expand_ancestors(slave, seen, depth + 1)


def backing_devices(path: str) -> set[str]:
    """Return the sysfs names of every block device ``path`` ultimately rests on.

    For a block device node this is the device itself (plus its whole disk and
    any devices it is layered on); for a regular file or directory it is the
    device holding its filesystem. Returns an empty set when the mapping can't
    be determined -- on non-Linux platforms, or for filesystems such as btrfs
    and ZFS that don't report a real ``st_dev`` -- so callers must treat an
    empty result as "unknown", never as "safe".
    """
    # os.major/os.minor and /sys are Linux-only; on other platforms there is
    # no device mapping to resolve, and callers fall back to comparing st_dev.
    if not hasattr(os, "major") or not os.path.isdir("/sys/dev/block"):
        return set()
    try:
        info = os.stat(path)
    except OSError:
        return set()
    if stat.S_ISBLK(info.st_mode):
        dev = info.st_rdev
    else:
        dev = info.st_dev
    if not dev:
        return set()
    name = _sysfs_name(os.major(dev), os.minor(dev))
    if name is None:
        return set()
    found: set[str] = set()
    _expand_ancestors(name, found)
    return found
