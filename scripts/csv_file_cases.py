"""The cases of ``vectors/csv_files/cases.json``: rows of cells and the exact bytes of the CSV file they give. Each
case names its header and rows by hand; the bytes are what ``audit_package.csv_file_bytes`` writes
(``iltero_schemas.vectors.csv_files``), kept as text with the byte order mark and the line ends escaped."""

from __future__ import annotations

from typing import Any

from iltero_schemas.vectors.csv_files import case_bytes

__all__ = ["csv_file_cases"]

_HEADER = ["first", "second"]
# A cell is written by itself, in the second column beside an ordinary first one.
_CELLS: dict[str, Any] = {
    "a_field_with_a_comma": "x,y",
    "a_field_with_a_semicolon": "x;y",
    "a_field_with_a_double_quote": 'say "hi"',
    "a_field_with_a_line_feed": "one\ntwo",
    "a_field_with_a_carriage_return": "one\rtwo",
    "a_field_that_starts_with_an_equals_sign": "=1+1",
    "a_field_that_starts_with_a_plus_sign": "+1",
    "a_field_that_starts_with_a_minus_sign": "-1",
    "a_field_that_starts_with_an_at_sign": "@SUM(A1)",
    "a_field_that_starts_with_a_tab": "\tx",
    "a_field_that_starts_with_a_carriage_return": "\rx",
    "a_field_that_starts_with_a_double_quote": '"x',
    "a_formula_after_a_semicolon": "a;=1+1",
    "a_formula_after_a_comma": "a,=1+1",
    "non_ascii_text": "é",
    "a_list_of_text": ["b", "a"],
    "an_empty_list": [],
    "a_flag_that_is_true": True,
    "a_flag_that_is_false": False,
    "a_whole_number": 7,
    "an_empty_cell": None,
    "an_empty_string": "",
}


def csv_file_cases() -> list[dict[str, Any]]:
    """Every case, with the bytes of its file as text."""
    cases: list[dict[str, Any]] = [
        {"name": name, "header": _HEADER, "rows": [["row", cell]]} for name, cell in _CELLS.items()
    ]
    cases.append({"name": "an_empty_string_beside_an_empty_cell", "header": _HEADER, "rows": [["", None]]})
    cases.append({"name": "a_file_with_a_header_and_no_row", "header": _HEADER, "rows": []})
    return [{**case, "csv": case_bytes(case).decode("utf-8")} for case in cases]
