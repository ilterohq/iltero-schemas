"""The cases of ``vectors/csv_files/cases.json``: a header row and rows of cells, and the exact bytes of the CSV file
that writing them gives (``audit_package.csv_file_bytes``).

A case is ``{name, header, rows, csv}``. A cell of ``rows`` is JSON ``null`` (the empty field), ``true`` or ``false``, a
whole number, text, or a list of text. ``csv`` is the file as text: the byte order mark is the character ``U+FEFF`` and
a line ends in a carriage return and a line feed; a program encodes it as UTF-8 to get the file's bytes.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from iltero_schemas.audit_package import Cell, csv_file_bytes
from iltero_schemas.vectors.paths import VECTORS

__all__ = ["CSV_FILE_VECTORS", "case_bytes", "case_cells"]

CSV_FILE_VECTORS = VECTORS / "csv_files"


def case_cells(case: Mapping[str, Any]) -> list[list[Cell]]:
    """The rows of ``case`` as cells: each list of text is a tuple."""
    return [[tuple(cell) if isinstance(cell, list) else cell for cell in row] for row in case["rows"]]


def case_bytes(case: Mapping[str, Any]) -> bytes:
    """The bytes of the CSV file that writing the header and rows of ``case`` gives."""
    header: Sequence[str] = case["header"]
    return csv_file_bytes(header, case_cells(case))
