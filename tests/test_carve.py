from __future__ import annotations

import os
from pathlib import Path

import pytest
from conftest import JPEG_BYTES, PDF_BYTES, PNG_BYTES, ZIP_BYTES, build_image, filler

from trasher.carve import backing_devices, extract, open_source, scan
from trasher.signatures import SIGNATURES, lookup


def test_scan_finds_jpeg_png_pdf_zip_at_known_offsets(tmp_path: Path, rng) -> None:
    img = tmp_path / "disk.img"
    offsets = build_image(
        img,
        rng,
        [1000, JPEG_BYTES, 2000, PNG_BYTES, 3000, PDF_BYTES, 4000, ZIP_BYTES, 500],
    )
    jpeg_off, png_off, pdf_off, zip_off = offsets

    opened = open_source(str(img))
    try:
        hits = list(scan(opened.stream, list(SIGNATURES.values())))
    finally:
        opened.stream.close()

    by_type = {h.signature.name: h for h in hits}

    assert by_type["jpg"].offset == jpeg_off
    assert by_type["jpg"].length == len(JPEG_BYTES)
    assert not by_type["jpg"].truncated

    assert by_type["png"].offset == png_off
    assert by_type["png"].length == len(PNG_BYTES)
    assert not by_type["png"].truncated

    assert by_type["pdf"].offset == pdf_off
    assert by_type["pdf"].length == len(PDF_BYTES)
    assert not by_type["pdf"].truncated

    assert by_type["zip"].offset == zip_off
    assert by_type["zip"].length == len(ZIP_BYTES)
    assert not by_type["zip"].truncated


def test_header_straddling_chunk_boundary_is_still_found(tmp_path: Path, rng) -> None:
    """Regression test: a signature header split across two read chunks
    must still be found exactly once, at the correct absolute offset."""
    img = tmp_path / "disk.img"
    # Place the JPEG header so that it straddles a small chunk_size boundary.
    prefix_len = 100
    offsets = build_image(img, rng, [prefix_len, JPEG_BYTES, 500])
    (jpeg_off,) = offsets

    header_len = len(SIGNATURES["jpg"].header)
    for split in range(1, header_len):
        # chunk_size chosen so the header's magic bytes are split right
        # down the middle at various points.
        chunk_size = prefix_len + split
        opened = open_source(str(img))
        try:
            hits = list(scan(opened.stream, [SIGNATURES["jpg"]], chunk_size=chunk_size))
        finally:
            opened.stream.close()

        assert len(hits) == 1, f"split={split} chunk_size={chunk_size} found {len(hits)} hits"
        assert hits[0].offset == jpeg_off
        assert hits[0].length == len(JPEG_BYTES)


def test_header_straddling_boundary_with_multiple_signature_lengths(tmp_path: Path, rng) -> None:
    """Same as above, but with a mixed signature set (different header
    lengths), which exercises the overlap/dedup boundary logic harder."""
    img = tmp_path / "disk.img"
    prefix_len = 200
    offsets = build_image(img, rng, [prefix_len, PNG_BYTES, 300, JPEG_BYTES, 300])
    png_off, jpeg_off = offsets

    signatures = lookup(["jpg", "png", "bmp", "ole2"])
    for chunk_size in range(4, 64, 3):
        opened = open_source(str(img))
        try:
            hits = list(scan(opened.stream, signatures, chunk_size=chunk_size))
        finally:
            opened.stream.close()

        by_type = {h.signature.name: h for h in hits}
        assert by_type["png"].offset == png_off, f"chunk_size={chunk_size}"
        assert by_type["jpg"].offset == jpeg_off, f"chunk_size={chunk_size}"
        # No duplicate hits for either type.
        assert sum(1 for h in hits if h.signature.name == "png") == 1
        assert sum(1 for h in hits if h.signature.name == "jpg") == 1


def test_truncated_hit_when_no_footer_present(tmp_path: Path, rng) -> None:
    img = tmp_path / "disk.img"
    # gzip has no footer signature at all -- carving should fall back to
    # max_size (here overridden small) and mark the hit truncated.
    gzip_sig = SIGNATURES["gzip"]
    payload = gzip_sig.header + filler(rng, 5000)
    offsets = build_image(img, rng, [777, payload, 200])
    (gzip_off,) = offsets

    import dataclasses

    small_gzip = dataclasses.replace(gzip_sig, max_size=1000)

    opened = open_source(str(img))
    try:
        hits = list(scan(opened.stream, [small_gzip]))
    finally:
        opened.stream.close()

    assert len(hits) == 1
    hit = hits[0]
    assert hit.offset == gzip_off
    assert hit.truncated is True
    assert hit.length == 1000


def test_jpeg_without_footer_is_truncated_at_max_size(tmp_path: Path, rng) -> None:
    img = tmp_path / "disk.img"
    import dataclasses

    jpg_sig = SIGNATURES["jpg"]
    small_jpg = dataclasses.replace(jpg_sig, max_size=50)
    # JPEG header with no FF D9 footer anywhere nearby.
    payload = jpg_sig.header + filler(rng, 500)
    build_image(img, rng, [10, payload])

    opened = open_source(str(img))
    try:
        hits = list(scan(opened.stream, [small_jpg]))
    finally:
        opened.stream.close()

    assert len(hits) == 1
    assert hits[0].truncated is True
    assert hits[0].length == 50


def test_types_filtering_only_returns_requested_signatures(tmp_path: Path, rng) -> None:
    img = tmp_path / "disk.img"
    build_image(img, rng, [100, JPEG_BYTES, 100, PNG_BYTES, 100])

    opened = open_source(str(img))
    try:
        hits = list(scan(opened.stream, lookup(["png"])))
    finally:
        opened.stream.close()

    assert len(hits) == 1
    assert hits[0].signature.name == "png"


def test_extract_round_trips_exact_bytes(tmp_path: Path, rng) -> None:
    img = tmp_path / "disk.img"
    offsets = build_image(img, rng, [321, JPEG_BYTES, 100])
    (jpeg_off,) = offsets

    opened = open_source(str(img))
    try:
        hits = list(scan(opened.stream, [SIGNATURES["jpg"]]))
        assert len(hits) == 1
        dest = tmp_path / "out" / "recovered.jpg"
        extract(opened.stream, hits[0], str(dest))
    finally:
        opened.stream.close()

    assert dest.read_bytes() == JPEG_BYTES
    assert hits[0].offset == jpeg_off


def test_limit_stops_after_n_hits(tmp_path: Path, rng) -> None:
    img = tmp_path / "disk.img"
    layout: list[bytes | int] = [100]
    for _ in range(5):
        layout += [JPEG_BYTES, 200]
    build_image(img, rng, layout)

    opened = open_source(str(img))
    try:
        hits = list(scan(opened.stream, [SIGNATURES["jpg"]], limit=2))
    finally:
        opened.stream.close()

    assert len(hits) == 2


def test_offset_and_end_bound_the_scan(tmp_path: Path, rng) -> None:
    img = tmp_path / "disk.img"
    offsets = build_image(img, rng, [100, JPEG_BYTES, 100, JPEG_BYTES, 100])
    _first_off, second_off = offsets

    opened = open_source(str(img))
    try:
        # Window that only covers the second JPEG.
        hits = list(
            scan(
                opened.stream,
                [SIGNATURES["jpg"]],
                start=second_off,
                end=second_off + len(JPEG_BYTES),
            )
        )
    finally:
        opened.stream.close()

    assert len(hits) == 1
    assert hits[0].offset == second_off


def test_header_end_rejects_header_starting_at_or_past_boundary(tmp_path: Path, rng) -> None:
    """A header_end at (or before) the header's start offset must reject it.

    This is the ``--near`` use case: a region's header may only start
    inside the region itself.
    """
    img = tmp_path / "disk.img"
    jpg = SIGNATURES["jpg"]
    # header ... 50 bytes of "content" ... footer, so header and footer are
    # comfortably separated and header_end can sit strictly between them.
    offsets = build_image(img, rng, [1000, jpg.header, 50, jpg.footer, 100])
    header_off, _footer_off = offsets

    opened = open_source(str(img))
    try:
        hits = list(scan(opened.stream, [jpg], header_end=header_off))
    finally:
        opened.stream.close()

    assert hits == []


def test_header_end_accepts_header_just_inside_and_finds_full_footer_past_it(
    tmp_path: Path, rng
) -> None:
    """A header starting just inside header_end is accepted, and the footer
    search/length bounding is still allowed to run out to `end`, past
    header_end."""
    img = tmp_path / "disk.img"
    jpg = SIGNATURES["jpg"]
    offsets = build_image(img, rng, [1000, jpg.header, 50, jpg.footer, 100])
    header_off, footer_off = offsets
    expected_length = footer_off + len(jpg.footer) - header_off

    opened = open_source(str(img))
    try:
        hits = list(scan(opened.stream, [jpg], header_end=header_off + 1))
    finally:
        opened.stream.close()

    assert len(hits) == 1
    assert hits[0].offset == header_off
    assert hits[0].length == expected_length
    assert not hits[0].truncated


def test_header_end_none_keeps_default_behaviour(tmp_path: Path, rng) -> None:
    img = tmp_path / "disk.img"
    offsets = build_image(img, rng, [1000, JPEG_BYTES, 100])
    (jpeg_off,) = offsets

    opened = open_source(str(img))
    try:
        hits = list(scan(opened.stream, [SIGNATURES["jpg"]]))
    finally:
        opened.stream.close()

    assert len(hits) == 1
    assert hits[0].offset == jpeg_off


def test_no_signatures_yields_nothing(tmp_path: Path, rng) -> None:
    img = tmp_path / "disk.img"
    build_image(img, rng, [100, JPEG_BYTES, 100])

    opened = open_source(str(img))
    try:
        hits = list(scan(opened.stream, []))
    finally:
        opened.stream.close()

    assert hits == []


def test_open_source_missing_file_raises_trasher_error(tmp_path: Path) -> None:
    import pytest as _pytest

    from trasher.carve import TrasherError

    with _pytest.raises(TrasherError):
        open_source(str(tmp_path / "does-not-exist.img"))


def test_open_source_reports_correct_size(tmp_path: Path, rng) -> None:
    img = tmp_path / "disk.img"
    build_image(img, rng, [12345])

    opened = open_source(str(img))
    try:
        assert opened.size == 12345
        assert opened.is_block_device is False
    finally:
        opened.stream.close()


def test_mp4_hit_offset_accounts_for_header_offset(tmp_path: Path, rng) -> None:
    img = tmp_path / "disk.img"
    mp4_sig = SIGNATURES["mp4"]
    # Real MP4 layout: 4-byte box size, then "ftyp", then more data.
    box = b"\x00\x00\x00\x18" + b"ftyp" + b"isom" + b"\x00" * 12
    offsets = build_image(img, rng, [50, box, 50])
    (mp4_off,) = offsets

    opened = open_source(str(img))
    try:
        hits = list(scan(opened.stream, [mp4_sig]))
    finally:
        opened.stream.close()

    assert len(hits) == 1
    assert hits[0].offset == mp4_off


def _bmp(payload_len: int = 64) -> bytes:
    """A minimal but header-valid BMP: 14-byte file header + 40-byte DIB header."""
    size = 54 + payload_len
    return (
        b"BM"
        + size.to_bytes(4, "little")
        + b"\x00\x00\x00\x00"  # reserved, must be zero
        + (54).to_bytes(4, "little")  # pixel data offset
        + (40).to_bytes(4, "little")  # DIB header size (BITMAPINFOHEADER)
        + b"\x00" * 36
        + b"\xa5" * payload_len
    )


def _sqlite(page_size: int = 512, page_count: int = 3) -> bytes:
    header = bytearray(b"SQLite format 3\x00" + b"\x00" * 84)
    header[16:18] = page_size.to_bytes(2, "big")
    header[18] = 1  # write version
    header[19] = 1  # read version
    header[28:32] = page_count.to_bytes(4, "big")
    return bytes(header) + b"\x00" * (page_size * page_count - len(header))


def test_bmp_header_validation_rejects_random_false_positives(tmp_path: Path, rng) -> None:
    """A bare 'BM' in random data must not be reported -- it is 2 bytes of noise."""
    img = tmp_path / "noise.img"
    body = bytearray(filler(rng, 200_000))
    for pos in (5_000, 40_000, 120_000):
        body[pos : pos + 2] = b"BM"  # plausible-looking, but not a real BMP
    img.write_bytes(bytes(body))

    opened = open_source(str(img))
    with opened.stream:
        hits = list(scan(opened.stream, lookup(["bmp"]), end=opened.size))

    assert hits == []


def test_bmp_sizer_yields_exact_length(tmp_path: Path, rng) -> None:
    img = tmp_path / "disk.img"
    sample = _bmp()
    (offset,) = build_image(img, rng, [3000, sample, 9000])

    opened = open_source(str(img))
    with opened.stream:
        hits = list(scan(opened.stream, lookup(["bmp"]), end=opened.size))

    assert [(h.offset, h.length, h.truncated) for h in hits] == [(offset, len(sample), False)]


def test_sqlite_sizer_cuts_to_exact_database_length(tmp_path: Path, rng) -> None:
    """Without the header sizer this would run all the way to max_size/EOF."""
    img = tmp_path / "disk.img"
    sample = _sqlite()
    (offset,) = build_image(img, rng, [2048, sample, 30_000])

    opened = open_source(str(img))
    with opened.stream:
        hits = list(scan(opened.stream, lookup(["sqlite"]), end=opened.size))

    assert [(h.offset, h.length, h.truncated) for h in hits] == [(offset, len(sample), False)]


def test_sqlite_sizer_falls_back_when_page_count_is_zero(tmp_path: Path, rng) -> None:
    img = tmp_path / "disk.img"
    sample = bytearray(_sqlite())
    sample[28:32] = (0).to_bytes(4, "big")  # old SQLite: page count not trustworthy
    (offset,) = build_image(img, rng, [1024, bytes(sample), 4096])

    opened = open_source(str(img))
    with opened.stream:
        hits = list(scan(opened.stream, lookup(["sqlite"]), end=opened.size))

    assert len(hits) == 1
    assert hits[0].offset == offset
    assert hits[0].truncated is True  # bounded by EOF, not by the header


@pytest.mark.skipif(not os.path.isdir("/sys/class/block"), reason="requires Linux sysfs")
def test_backing_devices_resolves_a_file_to_its_disk(tmp_path: Path) -> None:
    """A regular file resolves to the block device(s) its filesystem sits on."""
    sample = tmp_path / "f.bin"
    sample.write_bytes(b"x")

    disks = backing_devices(str(sample))

    # tmpfs and friends legitimately resolve to nothing; only assert the shape.
    assert all(os.path.exists(f"/sys/class/block/{name}") for name in disks)


@pytest.mark.skipif(not os.path.isdir("/sys/class/block"), reason="requires Linux sysfs")
def test_backing_devices_includes_whole_disk_for_a_partition() -> None:
    """A partition must report its parent disk too.

    This is what stops `carve /dev/sda -o /mnt/on-sda3` from being allowed:
    comparing st_dev alone cannot see that relationship.
    """
    partitions = [
        name
        for name in os.listdir("/sys/class/block")
        if os.path.exists(f"/sys/class/block/{name}/partition")
    ]
    if not partitions:
        pytest.skip("no partitions visible in sysfs")
    part = partitions[0]
    parent = os.path.basename(os.path.dirname(os.path.realpath(f"/sys/class/block/{part}")))

    node = f"/dev/{part}"
    if not os.path.exists(node):
        pytest.skip(f"{node} not present")
    disks = backing_devices(node)

    assert part in disks
    assert parent in disks


def test_backing_devices_returns_empty_for_missing_path(tmp_path: Path) -> None:
    assert backing_devices(str(tmp_path / "nope")) == set()


class _CountingStream:
    """Wraps a binary stream and tallies how many bytes are read through it."""

    def __init__(self, stream) -> None:
        self._stream = stream
        self.bytes_read = 0

    def read(self, size: int = -1) -> bytes:
        data = self._stream.read(size)
        self.bytes_read += len(data)
        return data

    def seek(self, *args: int) -> int:
        return self._stream.seek(*args)

    def tell(self) -> int:
        return self._stream.tell()


def test_header_end_bounds_reading_not_just_matching(tmp_path: Path, rng) -> None:
    """A small region must not read to `end` just because `end` is far away.

    `--near` scans thousands of small regions with `end` extended by the
    largest signature's max_size so a file can finish past its region. If the
    main loop read all the way there, scanning a folder would read far more
    than scanning the whole disk. Headers are only *accepted* below
    header_end, so reading past it (beyond the straddle overlap) is waste.
    """
    img = tmp_path / "big.img"
    img.write_bytes(filler(rng, 4_000_000))
    size = img.stat().st_size

    with img.open("rb") as raw:
        stream = _CountingStream(raw)
        stream.seek(1_000_000)
        hits = list(
            scan(
                stream,
                lookup(["png", "zip"]),
                start=1_000_000,
                end=size,  # deliberately far past the region of interest
                header_end=1_000_000 + 4096,
            )
        )

    assert hits == []
    # Region of interest is 4 KiB; allow generous slack for chunking, but this
    # must be nowhere near the ~3 MB that reading through to `end` would cost.
    assert stream.bytes_read < 512 * 1024, f"read {stream.bytes_read} bytes for a 4 KiB region"


def test_region_scanning_finds_only_files_inside_regions(tmp_path: Path, rng) -> None:
    """Scanning a list of regions returns hits inside them and skips the rest."""
    img = tmp_path / "disk.img"
    first, second, third = build_image(
        img, rng, [5000, PNG_BYTES, 5000, PNG_BYTES, 5000, ZIP_BYTES, 5000]
    )

    opened = open_source(str(img))
    found = []
    with opened.stream:
        for region_start, region_end in [(first - 10, first + 10), (third - 10, third + 10)]:
            found += [
                h.offset
                for h in scan(
                    opened.stream,
                    lookup(["png", "zip"]),
                    start=region_start,
                    end=opened.size,
                    header_end=region_end,
                )
            ]

    assert sorted(found) == [first, third]
    assert second not in found


def test_backing_devices_is_safe_on_platforms_without_device_numbers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Windows has no os.major/os.minor; backing_devices must not raise there.

    This is what `trasher carve`'s same-device safety check calls, so an
    AttributeError here takes down the whole carve command off Linux.
    """
    sample = tmp_path / "f.bin"
    sample.write_bytes(b"x")
    monkeypatch.delattr(os, "major", raising=False)

    assert backing_devices(str(sample)) == set()
