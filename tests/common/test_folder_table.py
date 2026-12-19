"""Every conformance vector folder is described in ``folders.json``, and the table in the docs is made from it."""

from __future__ import annotations

import json
from typing import Any

import pytest

from iltero_schemas.vectors.folder_table import (
    FOLDERS_END,
    FOLDERS_FILE,
    FOLDERS_START,
    folder_table,
    with_folder_table,
)
from tests.conftest import ROOT, VECTORS

ENTRIES: list[dict[str, Any]] = json.loads((VECTORS / FOLDERS_FILE).read_text(encoding="utf-8"))
FOLDERS_ON_DISK = {
    path.name
    for path in VECTORS.iterdir()
    if path.is_dir() and path.name != "__pycache__" and not path.name.startswith(".")
}
DOCUMENT = (ROOT / "docs" / "03-conformance-vectors.md").read_text(encoding="utf-8")
MAX_LINE_LENGTH = 120


def test_every_vector_folder_on_disk_is_described_and_every_description_is_of_a_folder() -> None:
    assert {entry["folder"] for entry in ENTRIES} == FOLDERS_ON_DISK


def test_the_folders_are_sorted_and_none_is_repeated() -> None:
    names = [entry["folder"] for entry in ENTRIES]
    assert names == sorted(set(names))


def test_no_folder_has_an_empty_description() -> None:
    assert all(entry["holds"].strip() for entry in ENTRIES)


def test_the_folder_table_has_a_header_and_one_row_per_folder_within_the_line_length() -> None:
    lines = folder_table().splitlines()
    assert len(lines) == len(ENTRIES) + 2
    assert all(len(line) <= MAX_LINE_LENGTH for line in lines)


def test_the_table_in_the_docs_is_the_generated_table() -> None:
    start = DOCUMENT.index(FOLDERS_START) + len(FOLDERS_START)
    assert DOCUMENT[start : DOCUMENT.index(FOLDERS_END)] == "\n" + folder_table() + "\n"


def test_splicing_the_table_twice_gives_the_same_text() -> None:
    page = f"before\n{FOLDERS_START}\nold\n{FOLDERS_END}\nafter\n"
    once = with_folder_table(page)
    assert with_folder_table(once) == once
    assert once.startswith(f"before\n{FOLDERS_START}\n| Folder |")


@pytest.mark.parametrize(
    "page",
    [
        "no markers",
        f"{FOLDERS_START} only the start",
        f"{FOLDERS_END} only the end",
        f"{FOLDERS_END}\n{FOLDERS_START}",
        f"{FOLDERS_START}{FOLDERS_END}{FOLDERS_START}{FOLDERS_END}",
    ],
)
def test_a_missing_repeated_or_misordered_marker_is_refused(page: str) -> None:
    with pytest.raises(ValueError, match="marker"):
        with_folder_table(page)


def test_no_description_holds_a_bar_or_a_line_break() -> None:
    assert all(
        "|" not in entry["holds"] and "\n" not in entry["holds"] and "\r" not in entry["holds"] for entry in ENTRIES
    )


def test_each_entry_has_exactly_the_keys_folder_and_holds() -> None:
    assert all(set(entry) == {"folder", "holds"} for entry in ENTRIES)
