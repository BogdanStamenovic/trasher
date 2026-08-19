"""Locate the physical disk regions occupied by a folder's surviving files.

A deleted file has no directory entry, so it cannot be found by path. But
filesystems tend to allocate a file's blocks near its directory, so the
*surviving* files in a folder reveal which physical regions of the
underlying partition that folder occupies. Deleted files that used to live
in that folder are very likely to still be sitting in the unallocated gaps
among those same regions -- scanning only those regions instead of the
whole device is dramatically faster.

This module is Linux-specific (it shells out to the ``FIEMAP`` ioctl and to
``/sys/dev/block``). On other platforms every function here either returns
an empty/None result or raises :class:`~trasher.carve.TrasherError`, so
importing this module and building the CLI's ``--help`` text stays safe
everywhere; only actually calling :func:`folder_regions` requires Linux.

Nothing in this module opens a raw block device -- it only ever reads
ordinary files (via ``FIEMAP``, which needs no special privileges) and
``/sys`` and ``/proc`` metadata.
"""

from __future__ import annotations

import os
import stat as stat_module
import struct
import sys
from dataclasses import dataclass

from trasher.carve import TrasherError

try:
    import fcntl
except ImportError:  # pragma: no cover - exercised only on non-Unix platforms
    fcntl = None  # type: ignore[assignment]

__all__ = [
    "FS_IOC_FIEMAP",
    "FolderMap",
    "device_for_path",
    "file_extents",
    "folder_regions",
    "merge_regions",
    "subtract_regions",
]

#: ioctl request number for FIEMAP (Linux, all architectures trasher targets).
FS_IOC_FIEMAP = 0xC020660B

# struct fiemap header: fm_start, fm_length, fm_flags, fm_mapped_extents,
# fm_extent_count, fm_reserved (all unsigned, 8+8+4+4+4+4 = 32 bytes).
_FIEMAP_HEADER = struct.Struct("=QQIIII")
# struct fiemap_extent: only the first three fields are needed here --
# fe_logical, fe_physical, fe_length (each 8 bytes). The struct is actually
# 56 bytes wide (padded with fe_flags and reserved fields we don't parse).
_FIEMAP_EXTENT = struct.Struct("=QQQ")
_FIEMAP_EXTENT_SIZE = 56

# Safety cap on how many extents we'll ever collect for one file, so a
# pathological/corrupt filesystem can't make us loop forever.
_MAX_EXTENTS = 1 << 20


@dataclass(frozen=True)
class FolderMap:
    """Physical disk regions worth scanning for files deleted from a folder.

    Attributes:
        device: Block device node the folder's filesystem lives on, e.g.
            ``/dev/sda3``. Offsets in ``regions`` are relative to this
            device (which, for FIEMAP, is the partition, not the whole
            disk).
        regions: Merged ``(start, end)`` byte ranges (end exclusive) worth
            scanning, already clamped to ``[0, fs_size]``.
        live_bytes: Total bytes spanned by the folder's own surviving file
            extents (after merging), before any margin is added.
        scan_bytes: Total bytes covered by ``regions``.
        file_count: Number of regular files whose extents were mapped.
        extent_count: Total number of raw extents collected.
        fs_size: Size, in bytes, of the filesystem/device ``regions`` is
            relative to.
    """

    device: str
    regions: list[tuple[int, int]]
    live_bytes: int
    scan_bytes: int
    file_count: int
    extent_count: int
    fs_size: int


def file_extents(path: str) -> list[tuple[int, int]]:
    """Return ``(physical_start, length)`` byte extents for a regular file.

    Uses the ``FIEMAP`` ioctl, which only needs read access to the file --
    no root, and it never touches the raw block device. Extents reported
    with ``fe_physical == 0`` (unmapped, e.g. inline/holes) are skipped.

    Returns an empty list on any error: unsupported filesystem, permission
    denied, a special file, or a platform without ``fcntl``/FIEMAP.
    """
    if sys.platform != "linux" or fcntl is None:
        return []

    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return []

    try:
        extents: list[tuple[int, int]] = []
        fm_start = 0
        while len(extents) < _MAX_EXTENTS:
            # Ask for a batch of extents per call. Python's fcntl.ioctl()
            # caps immutable (bytes) arguments at 1024 bytes; a bytearray
            # is mutated in place instead and has no such cap, so use one
            # here even though it costs an explicit copy back out below.
            count = 256
            buf = bytearray(_FIEMAP_HEADER.size + _FIEMAP_EXTENT_SIZE * count)
            _FIEMAP_HEADER.pack_into(buf, 0, fm_start, 0xFFFFFFFFFFFFFFFF, 0, 0, count, 0)
            try:
                fcntl.ioctl(fd, FS_IOC_FIEMAP, buf, True)
            except OSError:
                return []

            _fm_start, _fm_length, _fm_flags, mapped, _fm_extent_count, _reserved = (
                _FIEMAP_HEADER.unpack_from(buf, 0)
            )
            if mapped == 0:
                break

            last_logical = 0
            last_length = 0
            for i in range(mapped):
                off = _FIEMAP_HEADER.size + i * _FIEMAP_EXTENT_SIZE
                logical, physical, length = _FIEMAP_EXTENT.unpack_from(buf, off)
                last_logical, last_length = logical, length
                if physical != 0 and length > 0:
                    extents.append((physical, length))
                if len(extents) >= _MAX_EXTENTS:
                    break

            if mapped < count:
                # Fewer extents than we asked for: that was all of them.
                break

            # More extents may remain; resume just past the last one seen.
            fm_start = last_logical + max(last_length, 1)

        return extents
    except OSError:
        return []
    finally:
        os.close(fd)


def merge_regions(regions: list[tuple[int, int]], gap: int) -> list[tuple[int, int]]:
    """Sort ``regions`` by start and merge any two whose gap is <= ``gap``.

    Each region is a ``(start, end)`` pair with ``end`` exclusive. Pure
    function; does not touch the filesystem.
    """
    if not regions:
        return []

    ordered = sorted(regions)
    merged = [list(ordered[0])]
    for start, end in ordered[1:]:
        last = merged[-1]
        if start - last[1] <= gap:
            last[1] = max(last[1], end)
        else:
            merged.append([start, end])
    return [(s, e) for s, e in merged]


def subtract_regions(
    regions: list[tuple[int, int]], holes: list[tuple[int, int]]
) -> list[tuple[int, int]]:
    """Return ``regions`` with every range in ``holes`` cut out of it.

    Both inputs are lists of ``(start, end)`` pairs (end exclusive) and
    need not be pre-merged or sorted. Pure function; does not touch the
    filesystem.
    """
    if not regions:
        return []
    if not holes:
        return sorted(regions)

    merged_holes = merge_regions(holes, 0)
    result: list[tuple[int, int]] = []
    for start, end in sorted(regions):
        cur = start
        for hole_start, hole_end in merged_holes:
            if hole_end <= cur or hole_start >= end:
                continue
            if hole_start > cur:
                result.append((cur, min(hole_start, end)))
            cur = max(cur, hole_end)
            if cur >= end:
                break
        if cur < end:
            result.append((cur, end))
    return result


def device_for_path(path: str) -> str | None:
    """Resolve the block device node backing the filesystem holding ``path``.

    Returns something like ``/dev/sda3`` -- the *partition* device, since
    FIEMAP physical offsets are relative to the start of the filesystem,
    never the whole disk (``/dev/sda``). Returns ``None`` if it can't be
    determined (non-Linux, or the mapping is unavailable).
    """
    if sys.platform != "linux":
        return None

    try:
        st = os.stat(path)
    except OSError:
        return None

    major, minor = os.major(st.st_dev), os.minor(st.st_dev)
    try:
        link = os.readlink(f"/sys/dev/block/{major}:{minor}")
    except OSError:
        return None

    name = os.path.basename(link)
    if not name:
        return None
    return f"/dev/{name}"


def folder_regions(folder: str, *, margin: int, include_live: bool = False) -> FolderMap:
    """Compute the disk regions worth scanning for files deleted from ``folder``.

    Walks ``folder`` collecting the physical extents of every surviving
    regular file (symlinks and other non-regular files are skipped), then:

    1. ``live = merge_regions(raw, 0)`` -- the folder's own footprint.
    2. ``regions = merge_regions([(s - margin, s + n + margin) for s, n in raw], margin)``
       -- each extent padded by ``margin`` on both sides, then merged.
    3. Unless ``include_live``, the live footprint is subtracted back out of
       ``regions``: those blocks are still allocated to files that still
       exist, so scanning them would only re-find copies of live files.

    Regions are clamped to ``[0, fs_size]``.

    Raises:
        TrasherError: if the folder has no resolvable extents, or its
            backing device can't be determined.
    """
    device = device_for_path(folder)
    if device is None:
        raise TrasherError(
            f"cannot determine the block device backing {folder!r} "
            "(--near requires Linux and a resolvable /dev node)"
        )

    raw: list[tuple[int, int]] = []
    file_count = 0
    for dirpath, _dirnames, filenames in os.walk(folder, followlinks=False):
        for name in filenames:
            path = os.path.join(dirpath, name)
            try:
                st = os.lstat(path)
            except OSError:
                continue
            # Skip symlinks (lstat catches them before any follow) and
            # anything that isn't a plain regular file (devices, sockets,
            # FIFOs -- none of these have meaningful disk extents).
            if not stat_module.S_ISREG(st.st_mode):
                continue
            extents = file_extents(path)
            if extents:
                file_count += 1
                raw.extend(extents)

    if not raw:
        raise TrasherError(
            f"no resolvable extents found under {folder!r} -- it may have no files, its "
            f"files may be small enough to be stored inline in filesystem metadata, "
            "or its filesystem doesn't support FIEMAP; --near needs at least one surviving "
            "file to know where to look"
        )

    try:
        vfs = os.statvfs(folder)
        fs_size = vfs.f_frsize * vfs.f_blocks
    except OSError as exc:
        raise TrasherError(f"cannot determine filesystem size for {folder!r}: {exc}") from exc

    live = merge_regions([(s, s + n) for s, n in raw], 0)
    live_bytes = sum(e - s for s, e in live)

    padded = [(max(0, s - margin), s + n + margin) for s, n in raw]
    regions = merge_regions(padded, margin)
    if not include_live:
        regions = subtract_regions(regions, live)

    # Clamp to [0, fs_size].
    clamped: list[tuple[int, int]] = []
    for s, e in regions:
        s = max(0, s)
        e = min(fs_size, e)
        if e > s:
            clamped.append((s, e))
    regions = clamped

    scan_bytes = sum(e - s for s, e in regions)

    return FolderMap(
        device=device,
        regions=regions,
        live_bytes=live_bytes,
        scan_bytes=scan_bytes,
        file_count=file_count,
        extent_count=len(raw),
        fs_size=fs_size,
    )
