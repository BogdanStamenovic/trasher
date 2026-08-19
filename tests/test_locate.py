from __future__ import annotations

from pathlib import Path

from trasher.locate import file_extents, merge_regions, subtract_regions

# --- merge_regions -------------------------------------------------------


def test_merge_regions_empty_input() -> None:
    assert merge_regions([], 0) == []


def test_merge_regions_no_merge_when_gap_too_large() -> None:
    assert merge_regions([(0, 10), (20, 30)], 5) == [(0, 10), (20, 30)]


def test_merge_regions_merges_when_gap_within_tolerance() -> None:
    assert merge_regions([(0, 10), (15, 30)], 5) == [(0, 30)]


def test_merge_regions_merges_adjacent_regions_with_zero_gap() -> None:
    assert merge_regions([(0, 10), (10, 20)], 0) == [(0, 20)]


def test_merge_regions_merges_overlapping_regions() -> None:
    assert merge_regions([(0, 10), (5, 20)], 0) == [(0, 20)]


def test_merge_regions_merges_nested_regions() -> None:
    assert merge_regions([(0, 100), (10, 20)], 0) == [(0, 100)]


def test_merge_regions_sorts_out_of_order_input() -> None:
    assert merge_regions([(50, 60), (0, 10)], 0) == [(0, 10), (50, 60)]


def test_merge_regions_chains_multiple_merges_transitively() -> None:
    # (0,10) merges with (10,20) merges with (20,30), even though (0,10)
    # and (20,30) alone would not be within gap of each other.
    assert merge_regions([(0, 10), (10, 20), (20, 30)], 0) == [(0, 30)]


# --- subtract_regions ------------------------------------------------------


def test_subtract_regions_empty_regions() -> None:
    assert subtract_regions([], [(0, 10)]) == []


def test_subtract_regions_empty_holes_returns_regions_sorted() -> None:
    assert subtract_regions([(10, 20), (0, 5)], []) == [(0, 5), (10, 20)]


def test_subtract_regions_hole_fully_covers_region() -> None:
    assert subtract_regions([(5, 10)], [(0, 20)]) == []


def test_subtract_regions_hole_nested_inside_region_splits_it() -> None:
    assert subtract_regions([(0, 20)], [(5, 10)]) == [(0, 5), (10, 20)]


def test_subtract_regions_overlapping_hole_trims_one_side() -> None:
    assert subtract_regions([(0, 10)], [(5, 20)]) == [(0, 5)]
    assert subtract_regions([(10, 20)], [(0, 15)]) == [(15, 20)]


def test_subtract_regions_adjacent_hole_does_not_trim() -> None:
    # A hole that only touches the region's edge removes nothing.
    assert subtract_regions([(0, 10)], [(10, 20)]) == [(0, 10)]


def test_subtract_regions_no_overlap_leaves_region_untouched() -> None:
    assert subtract_regions([(0, 10)], [(100, 200)]) == [(0, 10)]


def test_subtract_regions_multiple_holes_in_one_region() -> None:
    assert subtract_regions([(0, 100)], [(10, 20), (50, 60)]) == [(0, 10), (20, 50), (60, 100)]


# --- file_extents ----------------------------------------------------------


def test_file_extents_missing_path_returns_empty_list() -> None:
    assert file_extents("/nonexistent/path/for/trasher/tests") == []


def test_file_extents_on_real_temp_file_is_sane(tmp_path: Path) -> None:
    target = tmp_path / "data.bin"
    target.write_bytes(b"x" * (1 << 20))  # 1 MiB, likely to get real extents

    extents = file_extents(str(target))

    # We can't assert exact extents (depends on the host filesystem, and
    # some filesystems/tmpfs don't support FIEMAP at all, in which case an
    # empty list is a valid, documented outcome) -- just that whatever is
    # returned is well-formed: physical_start/length pairs of non-negative
    # ints with positive length.
    assert isinstance(extents, list)
    for physical_start, length in extents:
        assert isinstance(physical_start, int)
        assert isinstance(length, int)
        assert physical_start >= 0
        assert length > 0
