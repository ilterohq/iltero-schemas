"""The table of conformance vector folders in the docs, written from ``folders.json``."""

from __future__ import annotations

import json

from iltero_schemas.vectors.paths import VECTORS

__all__ = ["FOLDERS_END", "FOLDERS_FILE", "FOLDERS_START", "folder_table", "with_folder_table"]

FOLDERS_FILE = "folders.json"
FOLDERS_START = "<!-- folders:start -->"
FOLDERS_END = "<!-- folders:end -->"
_TABLE_HEADER = ("| Folder | What it holds |", "| --- | --- |")


def folder_table() -> str:
    """The Markdown table of every vector folder, a header row then one row per folder, from ``folders.json``."""
    entries = json.loads((VECTORS / FOLDERS_FILE).read_text(encoding="utf-8"))
    rows = [f"| `{entry['folder']}/` | {entry['holds']} |" for entry in entries]
    return "\n".join([*_TABLE_HEADER, *rows])


def with_folder_table(page: str) -> str:
    """The page with the folder table between its two markers in place of what was there."""
    if page.count(FOLDERS_START) != 1 or page.count(FOLDERS_END) != 1:
        raise ValueError(f"The page must hold the markers {FOLDERS_START} and {FOLDERS_END}, each exactly once.")
    start = page.index(FOLDERS_START) + len(FOLDERS_START)
    end = page.index(FOLDERS_END)
    if end < start:
        raise ValueError(f"The marker {FOLDERS_START} must come before the marker {FOLDERS_END}.")
    return f"{page[:start]}\n{folder_table()}\n{page[end:]}"
