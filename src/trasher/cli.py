"""Command-line interface for trasher."""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import stat as stat_module
import sys
from collections.abc import Iterator, Sequence
from typing import TextIO

from trasher import __version__
from trasher.carve import (
    DEFAULT_CHUNK_SIZE,
    Hit,
    OpenedSource,
    ProgressCallback,
    TrasherError,
    backing_devices,
    extract,
    open_source,
    scan,
)
from trasher.locate import FolderMap, folder_regions
from trasher.signatures import SIGNATURES, Signature, lookup

__all__ = ["main"]

_SIZE_MULTIPLIERS = {"K": 1024, "M": 1024**2, "G": 1024**3}

#: Default --margin for --near: padding added around each of a folder's
#: extents before merging into scan regions. 64 MiB was measured (see
#: README) to be a strong default: on a 930.9G real-world filesystem it
#: brought scan coverage down to 0.07% of the disk while still finding all
#: the regions that mattered.
_DEFAULT_NEAR_MARGIN = 64 * 1024 * 1024


class UsageError(TrasherError):
    """A user input error that should map to exit code 2, not 1.

    Distinct from a generic :class:`TrasherError` (e.g. an unreadable
    device, exit code 1): this is for cases like an invalid ``--types``
    value, which is a mistake in how the command was invoked.
    """


def parse_size(text: str) -> int:
    """Parse an integer byte count with an optional K/M/G (binary) suffix.

    Examples: "1024" -> 1024, "10K" -> 10240, "5M" -> 5242880.
    """
    text = text.strip()
    if not text:
        raise ValueError("size value must not be empty")
    suffix = text[-1].upper()
    if suffix in _SIZE_MULTIPLIERS:
        digits = text[:-1]
        multiplier = _SIZE_MULTIPLIERS[suffix]
    else:
        digits = text
        multiplier = 1
    try:
        value = int(digits)
    except ValueError as exc:
        raise ValueError(f"invalid size {text!r}: expected an integer with optional K/M/G suffix") from exc
    if value < 0:
        raise ValueError(f"invalid size {text!r}: must not be negative")
    return value * multiplier


def _resolve_types(names: str | None) -> list[Signature]:
    if names is None:
        return list(SIGNATURES.values())
    requested = [n.strip() for n in names.split(",") if n.strip()]
    try:
        return lookup(requested)
    except ValueError as exc:
        raise UsageError(str(exc)) from exc


def _apply_max_size(signatures: list[Signature], max_size: int | None) -> list[Signature]:
    if max_size is None:
        return signatures
    return [dataclasses.replace(sig, max_size=max_size) for sig in signatures]


def _is_block_device(path: str) -> bool:
    try:
        st = os.stat(path)
    except OSError:
        return False
    return stat_module.S_ISBLK(st.st_mode)


def _maybe_warn_root(source: str, err: TextIO) -> None:
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None:
        return  # not available on this platform (e.g. Windows)
    if _is_block_device(source) and geteuid() != 0:
        print(
            f"hint: {source!r} looks like a raw block device; "
            "reading it usually requires root (try sudo)",
            file=err,
        )


def _progress_printer(source: str, err: TextIO, enabled: bool) -> ProgressCallback | None:
    if not enabled:
        return None

    last = {"pct": -1}

    def _cb(read: int, total: int | None) -> None:
        if not total:
            return
        pct = int(read * 100 / total)
        if pct != last["pct"]:
            last["pct"] = pct
            print(f"\rscanning {source}: {pct}% ({read}/{total} bytes)", end="", file=err)
            if pct >= 100:
                print(file=err)

    return _cb


def _human_size(n: float) -> str:
    """Format a byte count roughly the way `--near`'s summary line wants it.

    Examples: 664.3M, 930.9G, 115.6M, 64.0M.
    """
    for unit, divisor in (("G", 1024**3), ("M", 1024**2), ("K", 1024)):
        if n >= divisor:
            return f"{n / divisor:.1f}{unit}"
    return f"{n:.0f}B"


def _resolve_source(args: argparse.Namespace, err: TextIO) -> tuple[str, FolderMap | None]:
    """Resolve the ``source`` to scan/carve from either the positional arg or ``--near``.

    Argument-level validation (making sure exactly one of the two was
    given) already happened in :func:`main` via ``parser.error`` so that
    it exits like any other argparse usage error; this only handles the
    ``--near`` -> device/regions derivation.
    """
    if args.near is None:
        return args.source, None

    if args.offset or args.end is not None:
        print("warning: --offset/--end are ignored when --near is used", file=err)

    folder_map = folder_regions(args.near, margin=args.margin)
    pct = 100 * folder_map.scan_bytes / folder_map.fs_size if folder_map.fs_size else 0.0
    print(
        f"near: {args.near} -> {folder_map.device} | "
        f"{len(folder_map.regions)} region(s), "
        f"{_human_size(folder_map.scan_bytes)} of {_human_size(folder_map.fs_size)} "
        f"({pct:.2f}%) | margin {_human_size(args.margin)}",
        file=err,
    )
    return folder_map.device, folder_map


def _iter_region_hits(
    opened: OpenedSource,
    signatures: list[Signature],
    regions: list[tuple[int, int]],
    *,
    limit: int | None,
    progress: ProgressCallback | None,
) -> Iterator[Hit]:
    """Run :func:`~trasher.carve.scan` over each ``--near`` region in turn.

    Each region is scanned with ``start=region_start``, ``header_end=region_end``
    (so a header must start inside the region, but its body may run past it),
    and ``end`` extended by the largest selected signature's ``max_size`` (capped
    to the device size) so a file starting near the end of a region isn't cut
    off from a footer/size that lies just beyond it. ``limit`` applies to the
    total across every region.
    """
    max_size = max((sig.max_size for sig in signatures), default=0)
    yielded = 0
    for region_start, region_end in regions:
        if limit is not None and yielded >= limit:
            return
        region_limit = None if limit is None else limit - yielded
        region_read_end = min(region_end + max_size, opened.size)
        for hit in scan(
            opened.stream,
            signatures,
            start=region_start,
            end=region_read_end,
            chunk_size=DEFAULT_CHUNK_SIZE,
            limit=region_limit,
            progress=progress,
            header_end=region_end,
        ):
            yield hit
            yielded += 1


def _hit_to_dict(hit: Hit) -> dict[str, object]:
    return {
        "offset": hit.offset,
        "type": hit.signature.name,
        "ext": hit.signature.ext,
        "length": hit.length,
        "truncated": hit.truncated,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="trasher",
        description="Excavate deleted files from a disk or image by carving file signatures.",
    )
    parser.add_argument("--version", action="version", version=f"trasher {__version__}")
    parser.add_argument("-v", "--verbose", action="store_true", help="print progress to stderr")

    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("types", help="list supported file signatures")

    def add_filter_args(sp: argparse.ArgumentParser) -> None:
        sp.add_argument(
            "source",
            nargs="?",
            default=None,
            help="disk image file, or raw block device (requires root); omit when using --near",
        )
        sp.add_argument(
            "--types",
            metavar="a,b,c",
            help="comma-separated list of signature names to look for (default: all)",
        )
        sp.add_argument(
            "--offset",
            type=parse_size,
            default=0,
            metavar="N",
            help="absolute offset to start scanning at (supports K/M/G suffixes); "
            "ignored when --near is used",
        )
        sp.add_argument(
            "--end",
            type=parse_size,
            default=None,
            metavar="N",
            help="absolute offset to stop scanning at, exclusive (default: end of source); "
            "ignored when --near is used",
        )
        sp.add_argument(
            "--limit",
            type=int,
            default=None,
            metavar="N",
            help="stop after this many hits (applies to the total across --near regions too)",
        )
        sp.add_argument(
            "--max-size",
            type=parse_size,
            default=None,
            metavar="N",
            help="override every selected signature's max carve size",
        )
        sp.add_argument(
            "--near",
            metavar="FOLDER",
            default=None,
            help="scan only the disk region(s) near FOLDER's surviving files, instead of a "
            "whole device -- a locality heuristic (see README). Derives the source device "
            "automatically; mutually exclusive with the positional source. Requires Linux.",
        )
        sp.add_argument(
            "--margin",
            type=parse_size,
            default=_DEFAULT_NEAR_MARGIN,
            metavar="N",
            help="padding added around each of FOLDER's extents before merging into scan "
            "regions, only used with --near (supports K/M/G suffixes, default: 64M)",
        )

    scan_parser = subparsers.add_parser("scan", help="find and report deleted files without writing anything")
    add_filter_args(scan_parser)
    scan_parser.add_argument("--json", action="store_true", help="print hits as JSON Lines instead of a table")

    carve_parser = subparsers.add_parser("carve", help="find and write recovered files to an output directory")
    add_filter_args(carve_parser)
    carve_parser.add_argument("-o", "--output", required=True, metavar="OUTDIR", help="directory to write recovered files to")
    carve_parser.add_argument("--dry-run", action="store_true", help="report what would be carved without writing files")
    carve_parser.add_argument(
        "--unsafe-same-device",
        action="store_true",
        help="allow writing output onto the same device/filesystem as the source (DANGEROUS)",
    )

    return parser


def cmd_types(args: argparse.Namespace, out: TextIO) -> int:
    rows = sorted(SIGNATURES.values(), key=lambda s: s.name)
    name_w = max(len("name"), *(len(s.name) for s in rows))
    ext_w = max(len("ext"), *(len(s.ext) for s in rows))
    size_w = max(len("max_size"), *(len(str(s.max_size)) for s in rows))
    header = f"{'name':<{name_w}}  {'ext':<{ext_w}}  {'max_size':>{size_w}}  description"
    print(header, file=out)
    print("-" * len(header), file=out)
    for sig in rows:
        print(
            f"{sig.name:<{name_w}}  {sig.ext:<{ext_w}}  {sig.max_size:>{size_w}}  {sig.description}",
            file=out,
        )
    return 0


def cmd_scan(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    signatures = _apply_max_size(_resolve_types(args.types), args.max_size)
    source, folder_map = _resolve_source(args, err)
    _maybe_warn_root(source, err)

    opened = open_source(source)
    try:
        progress = _progress_printer(source, err, args.verbose)
        if folder_map is not None:
            hits = _iter_region_hits(
                opened, signatures, folder_map.regions, limit=args.limit, progress=progress
            )
        else:
            end = args.end if args.end is not None else opened.size
            hits = scan(
                opened.stream,
                signatures,
                start=args.offset,
                end=end,
                chunk_size=DEFAULT_CHUNK_SIZE,
                limit=args.limit,
                progress=progress,
            )

        counts: dict[str, int] = {}
        if not args.json:
            print(f"{'offset':>12}  {'type':<8}  {'length':>12}  truncated", file=out)
        for hit in hits:
            counts[hit.signature.name] = counts.get(hit.signature.name, 0) + 1
            if args.json:
                print(json.dumps(_hit_to_dict(hit)), file=out)
            else:
                print(
                    f"{hit.offset:>12}  {hit.signature.name:<8}  {hit.length:>12}  {hit.truncated}",
                    file=out,
                )

        if not args.json:
            total = sum(counts.values())
            print(f"\n{total} hit(s)", file=out)
            for name in sorted(counts):
                print(f"  {name}: {counts[name]}", file=out)
    finally:
        opened.stream.close()
    return 0


def cmd_carve(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    signatures = _apply_max_size(_resolve_types(args.types), args.max_size)
    source, folder_map = _resolve_source(args, err)
    _maybe_warn_root(source, err)

    outdir = args.output
    os.makedirs(outdir, exist_ok=True)

    try:
        source_dev = os.stat(source).st_dev
        outdir_dev = os.stat(outdir).st_dev
    except OSError as exc:
        raise TrasherError(f"cannot stat source or output directory: {exc.strerror or exc}") from exc

    # Comparing st_dev alone is not enough when the source is a block device:
    # os.stat("/dev/sda").st_dev describes devtmpfs, not the disk, so the check
    # would silently never fire in exactly the case it exists for. Resolve both
    # sides to the real backing disks and fall back to st_dev only when that
    # mapping is unavailable (non-Linux, btrfs/ZFS, and similar). When --near
    # was used, `source` is already the derived device (e.g. /dev/sda3), so
    # this also catches carving near a folder while writing output back onto
    # the same physical disk.
    source_disks = backing_devices(source)
    outdir_disks = backing_devices(outdir)
    if source_disks and outdir_disks:
        same_device = bool(source_disks & outdir_disks)
        shared = ", ".join(sorted(source_disks & outdir_disks))
    else:
        same_device = source_dev == outdir_dev
        shared = ""

    if same_device:
        if not args.unsafe_same_device:
            raise TrasherError(
                f"refusing to carve into {outdir!r}: it is on the same device/filesystem as "
                f"the source {source!r}"
                + (f" (shared block device: {shared})" if shared else "")
                + ". Writing recovered files there risks overwriting "
                "the very data you are trying to recover. Choose an output directory on a "
                "different disk, or pass --unsafe-same-device to override (not recommended)."
            )
        print(
            "WARNING: --unsafe-same-device given -- writing carved output onto the same "
            "device as the source. This can overwrite unallocated space you have not carved "
            "yet and destroy recoverable data. Proceed at your own risk.",
            file=err,
        )

    opened = open_source(source)
    try:
        progress = _progress_printer(source, err, args.verbose)
        if folder_map is not None:
            hits = _iter_region_hits(
                opened, signatures, folder_map.regions, limit=args.limit, progress=progress
            )
        else:
            end = args.end if args.end is not None else opened.size
            hits = scan(
                opened.stream,
                signatures,
                start=args.offset,
                end=end,
                chunk_size=DEFAULT_CHUNK_SIZE,
                limit=args.limit,
                progress=progress,
            )

        counts: dict[str, int] = {}
        for hit in hits:
            index = counts.get(hit.signature.name, 0)
            counts[hit.signature.name] = index + 1
            dest = os.path.join(outdir, hit.signature.name, f"{index:06d}_{hit.offset}.{hit.signature.ext}")
            if args.dry_run:
                print(f"would carve {dest} ({hit.length} bytes, truncated={hit.truncated})", file=out)
            else:
                extract(opened.stream, hit, dest)
                print(f"carved {dest} ({hit.length} bytes, truncated={hit.truncated})", file=out)

        total = sum(counts.values())
        verb = "would carve" if args.dry_run else "carved"
        print(f"\n{verb} {total} file(s)", file=out)
        for name in sorted(counts):
            print(f"  {name}: {counts[name]}", file=out)
    finally:
        opened.stream.close()
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    out = sys.stdout
    err = sys.stderr

    if args.command in ("scan", "carve"):
        if args.source is None and args.near is None:
            parser.error("either a positional source or --near FOLDER is required")
        if args.source is not None and args.near is not None:
            parser.error("source and --near FOLDER are mutually exclusive")

    try:
        if args.command == "types":
            return cmd_types(args, out)
        elif args.command == "scan":
            return cmd_scan(args, out, err)
        elif args.command == "carve":
            return cmd_carve(args, out, err)
        else:  # pragma: no cover - argparse `required=True` prevents this
            parser.print_help(err)
            return 2
    except UsageError as exc:
        print(f"error: {exc}", file=err)
        return 2
    except TrasherError as exc:
        print(f"error: {exc}", file=err)
        return 1
    except OSError as exc:
        print(f"error: {exc.strerror or exc}", file=err)
        return 1
    except ValueError as exc:
        print(f"error: {exc}", file=err)
        return 1
    except KeyboardInterrupt:
        print("interrupted", file=err)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
