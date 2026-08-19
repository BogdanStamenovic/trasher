from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import JPEG_BYTES, PNG_BYTES, build_image

from trasher.cli import main, parse_size


def test_parse_size_suffixes() -> None:
    assert parse_size("0") == 0
    assert parse_size("1024") == 1024
    assert parse_size("10K") == 10 * 1024
    assert parse_size("5M") == 5 * 1024 * 1024
    assert parse_size("2G") == 2 * 1024 * 1024 * 1024
    assert parse_size("2g") == 2 * 1024 * 1024 * 1024


def test_parse_size_rejects_garbage() -> None:
    with pytest.raises(ValueError):
        parse_size("not-a-size")


def test_cli_version_exits_zero(capsys) -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["--version"])
    assert exc_info.value.code == 0


def test_cli_types_exits_zero_and_lists_jpg(capsys) -> None:
    rc = main(["types"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "jpg" in out
    assert "png" in out


def test_cli_scan_finds_hits_table_output(tmp_path: Path, rng, capsys) -> None:
    img = tmp_path / "disk.img"
    offsets = build_image(img, rng, [100, JPEG_BYTES, 200, PNG_BYTES, 100])
    jpeg_off, png_off = offsets

    rc = main(["scan", str(img)])
    out = capsys.readouterr().out
    assert rc == 0
    assert str(jpeg_off) in out
    assert str(png_off) in out
    assert "2 hit(s)" in out


def test_cli_scan_json_output_is_jsonl(tmp_path: Path, rng, capsys) -> None:
    img = tmp_path / "disk.img"
    offsets = build_image(img, rng, [100, JPEG_BYTES, 100])
    (jpeg_off,) = offsets

    rc = main(["scan", str(img), "--json", "--types", "jpg"])
    out = capsys.readouterr().out
    assert rc == 0
    lines = [line for line in out.splitlines() if line.strip()]
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["offset"] == jpeg_off
    assert record["type"] == "jpg"
    assert record["truncated"] is False


def test_cli_scan_unknown_type_is_usage_error(tmp_path: Path, rng, capsys) -> None:
    img = tmp_path / "disk.img"
    build_image(img, rng, [100, JPEG_BYTES, 100])

    rc = main(["scan", str(img), "--types", "not-a-real-type"])
    err = capsys.readouterr().err
    assert rc == 2
    assert "not-a-real-type" in err


def test_cli_scan_missing_source_is_runtime_error(tmp_path: Path, capsys) -> None:
    rc = main(["scan", str(tmp_path / "nope.img")])
    err = capsys.readouterr().err
    assert rc == 1
    assert "nope.img" in err


def test_cli_bad_arguments_exit_two() -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["scan"])  # missing required `source`
    assert exc_info.value.code == 2


def test_cli_scan_neither_source_nor_near_exits_two() -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["scan"])
    assert exc_info.value.code == 2


def test_cli_scan_both_source_and_near_exits_two(tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["scan", str(tmp_path / "disk.img"), "--near", str(tmp_path)])
    assert exc_info.value.code == 2


def test_cli_carve_both_source_and_near_exits_two(tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(
            [
                "carve",
                str(tmp_path / "disk.img"),
                "--near",
                str(tmp_path),
                "-o",
                str(tmp_path / "out"),
            ]
        )
    assert exc_info.value.code == 2


def test_cli_carve_writes_files(tmp_path: Path, rng, capsys) -> None:
    img = tmp_path / "disk.img"
    offsets = build_image(img, rng, [100, JPEG_BYTES, 100])
    (jpeg_off,) = offsets
    outdir = tmp_path / "out"

    # tmp_path puts source and output on the same filesystem, so the
    # same-device safety refusal (tested separately below) is deliberately
    # bypassed here -- this test is only about the carve/write mechanics.
    rc = main(["carve", str(img), "-o", str(outdir), "--types", "jpg", "--unsafe-same-device"])
    out = capsys.readouterr().out
    assert rc == 0

    carved = outdir / "jpg" / f"000000_{jpeg_off}.jpg"
    assert carved.exists()
    assert carved.read_bytes() == JPEG_BYTES
    assert "carved 1 file(s)" in out


def test_cli_carve_dry_run_writes_nothing(tmp_path: Path, rng, capsys) -> None:
    img = tmp_path / "disk.img"
    build_image(img, rng, [100, JPEG_BYTES, 100])
    outdir = tmp_path / "out"

    rc = main(
        ["carve", str(img), "-o", str(outdir), "--dry-run", "--types", "jpg", "--unsafe-same-device"]
    )
    out = capsys.readouterr().out
    assert rc == 0
    assert "would carve" in out
    # dry-run must not create the per-type subdirectory / files
    assert not (outdir / "jpg").exists()


def test_cli_carve_refuses_same_device_output(tmp_path: Path, rng, capsys) -> None:
    img = tmp_path / "disk.img"
    build_image(img, rng, [100, JPEG_BYTES, 100])
    # tmp_path is a single filesystem, so this output dir is on the same
    # device as the source image -- carve must refuse.
    outdir = tmp_path / "out"

    rc = main(["carve", str(img), "-o", str(outdir), "--types", "jpg"])
    err = capsys.readouterr().err
    assert rc == 1
    assert "same device" in err or "same filesystem" in err.lower() or "device" in err.lower()
    assert not (outdir / "jpg").exists()


def test_cli_carve_unsafe_same_device_override_writes_files(tmp_path: Path, rng, capsys) -> None:
    img = tmp_path / "disk.img"
    offsets = build_image(img, rng, [100, JPEG_BYTES, 100])
    (jpeg_off,) = offsets
    outdir = tmp_path / "out"

    rc = main(["carve", str(img), "-o", str(outdir), "--types", "jpg", "--unsafe-same-device"])
    captured = capsys.readouterr()
    assert rc == 0
    assert "WARNING" in captured.err
    carved = outdir / "jpg" / f"000000_{jpeg_off}.jpg"
    assert carved.exists()
