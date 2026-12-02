"""The names an audit package's archive can hold: what a ustar archive can name, and where a package keeps a run."""

from __future__ import annotations

from iltero_schemas.models.common.archive_names import (
    RECORD_FILE_NAME,
    RUNS_FOLDER,
    UNITS_FOLDER,
    USTAR_NAME_BYTES,
    USTAR_PREFIX_BYTES,
    fits_ustar_name,
    is_inside_another,
)


def test_a_ustar_name_is_a_short_name_or_one_with_a_split() -> None:
    assert fits_ustar_name("a" * USTAR_NAME_BYTES)
    assert fits_ustar_name("a/" + "b" * USTAR_NAME_BYTES)
    assert not fits_ustar_name("a" * (USTAR_NAME_BYTES + 1))


def test_a_ustar_name_split_has_at_most_a_full_prefix_before_it_and_a_full_name_after_it() -> None:
    assert fits_ustar_name("a" * USTAR_PREFIX_BYTES + "/" + "b" * USTAR_NAME_BYTES)
    assert not fits_ustar_name("a" * (USTAR_PREFIX_BYTES + 1) + "/" + "b" * USTAR_NAME_BYTES)
    assert not fits_ustar_name("a" * USTAR_PREFIX_BYTES + "/" + "b" * (USTAR_NAME_BYTES + 1))


def test_a_path_is_inside_another_when_a_whole_folder_of_it_is_listed() -> None:
    paths = frozenset({"runs/a", "runs/b/c"})
    assert is_inside_another("runs/a/x", paths)
    assert is_inside_another("runs/b/c/d/e", paths)
    assert not is_inside_another("runs/a", paths)
    assert not is_inside_another("runs/ab/x", paths)
    assert not is_inside_another("runs/b", paths)


def test_the_folders_a_package_keeps_a_run_and_its_records_under_are_named_once() -> None:
    assert (RUNS_FOLDER, UNITS_FOLDER, RECORD_FILE_NAME) == ("runs", "units", "car.json")
