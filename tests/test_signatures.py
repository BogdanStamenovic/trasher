from __future__ import annotations

import pytest

from trasher.signatures import SIGNATURES, lookup


def test_signatures_registry_covers_expected_types() -> None:
    expected = {
        "jpg",
        "png",
        "gif87a",
        "gif89a",
        "bmp",
        "pdf",
        "zip",
        "gzip",
        "7z",
        "rar",
        "sqlite",
        "mp3",
        "wav",
        "mp4",
        "elf",
        "ole2",
    }
    assert expected <= SIGNATURES.keys()


def test_lookup_returns_matching_signatures() -> None:
    sigs = lookup(["jpg", "png"])
    assert [s.name for s in sigs] == ["jpg", "png"]


def test_lookup_unknown_type_raises_clear_error() -> None:
    with pytest.raises(ValueError, match="unknown signature type"):
        lookup(["jpg", "not-a-real-type"])


def test_lookup_error_names_the_bad_value() -> None:
    with pytest.raises(ValueError, match="not-a-real-type"):
        lookup(["not-a-real-type"])


def test_mp4_header_offset_is_positive() -> None:
    assert SIGNATURES["mp4"].header_offset == 4
    assert SIGNATURES["mp4"].header == b"ftyp"
