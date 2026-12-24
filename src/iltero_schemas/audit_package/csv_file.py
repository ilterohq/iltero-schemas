"""The bytes of a comma-separated values (CSV) file, as the population table is written.

The file starts with a UTF-8 byte order mark, once, so that spreadsheet programs read non-ASCII text correctly. Every
line, the last included, ends in a carriage return and a line feed. A field is quoted, with each double quote doubled,
if and only if it holds a comma, a semicolon, a double quote, a carriage return or a line feed. An empty cell is the
empty field.
The writer is written by hand, not built on the ``csv`` module, so its bytes are the same on every platform.

A cell is text, a flag (``true`` or ``false``), a whole number, a list of text (its canonical JSON, RFC 8785), or None,
which is the empty field. A text cell that a spreadsheet program could read as a formula, one that starts with
``=``, ``+``, ``-``, ``@``, a tab, a carriage return or a double quote, is written as the canonical JSON of the text
instead, so it starts with a double quote and a reader of the file takes it back with a JSON parser.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import Final

from iltero_schemas.audit_package.population_table import POPULATION_COLUMNS, Cell, PopulationRow
from iltero_schemas.canonical import canonical_bytes

__all__ = ["BYTE_ORDER_MARK", "csv_file_bytes", "population_csv"]

BYTE_ORDER_MARK: Final = b"\xef\xbb\xbf"
_LINE_END: Final = "\r\n"
_NEEDS_QUOTES: Final = ',;"\r\n'
# The first characters that make a spreadsheet program read a cell as a formula, or a cell that already looks like text
# in quotes.
_FORMULA_STARTS: Final = '=+-@\t\r"'


def _text(value: str) -> str:
    """``value``, or its canonical JSON when it starts with a character a spreadsheet program reads as a formula."""
    if value and value[0] in _FORMULA_STARTS:
        return canonical_bytes(value).decode("utf-8")
    return value


def _cell_text(cell: Cell) -> str:
    if cell is None:
        return ""
    if isinstance(cell, bool):
        return "true" if cell else "false"
    if isinstance(cell, int):
        return str(cell)
    if isinstance(cell, str):
        return _text(cell)
    return canonical_bytes(list(cell)).decode("utf-8")


def _field(text: str) -> str:
    if any(character in text for character in _NEEDS_QUOTES):
        return '"' + text.replace('"', '""') + '"'
    return text


def csv_file_bytes(header: Sequence[str], rows: Iterable[Sequence[Cell]]) -> bytes:
    """The CSV file with the header row ``header`` and one line for each of ``rows``, as UTF-8 bytes that start with a
    byte order mark."""
    lines = [",".join(_field(name) for name in header)]
    lines.extend(",".join(_field(_cell_text(cell)) for cell in row) for row in rows)
    return BYTE_ORDER_MARK + "".join(line + _LINE_END for line in lines).encode("utf-8")


def population_csv(rows: Sequence[PopulationRow]) -> bytes:
    """The population table ``rows`` as a CSV file: the header row of ``POPULATION_COLUMNS``, then one line for each
    row, in the order given."""
    return csv_file_bytes(POPULATION_COLUMNS, [row.cells() for row in rows])
