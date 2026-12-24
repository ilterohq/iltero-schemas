"""The names an audit package's archive can hold: what a ustar archive can name, so every path a record or a package
lists must fit it, and the folders the package keeps a run and its records under. They live here, below the record and
package models, so both can use them without importing each other."""

from __future__ import annotations

from typing import Final

__all__ = [
    "MONTH_LABEL_PATTERN",
    "OTHER_RECORDS_FOLDER",
    "RECORD_FILE_NAME",
    "RUNS_FOLDER",
    "RUN_LISTS_FOLDER",
    "UNITS_FOLDER",
    "USTAR_NAME_BYTES",
    "USTAR_PREFIX_BYTES",
    "fits_ustar_name",
    "is_inside_another",
]

# The folder of the files the contract defines in an audit package (``iltero_schemas.audit_package.layout``).
RUNS_FOLDER: Final = "runs"
# The folder of the run lists of an audit package's months, one file for each month: ``run-lists/<YYYY-MM>.json``.
RUN_LISTS_FOLDER: Final = "run-lists"
# The month a run list is kept under in its file name, ``YYYY-MM``, and in every run list's messages.
MONTH_LABEL_PATTERN: Final = r"[0-9]{4}-(0[1-9]|1[0-2])"
# The folder of a run holding one folder per unit, and the name a record is kept under in its unit's folder.
UNITS_FOLDER: Final = "units"
RECORD_FILE_NAME: Final = "car.json"
# The folder of a run holding, for each unit, the other records the run statement accepts for it, each in a file named
# by its digest: ``other-records/<unit>/<hex>.json`` (``iltero_schemas.audit_package.layout.other_record_path``).
OTHER_RECORDS_FOLDER: Final = "other-records"
# A ustar archive names a file in two fields: a name of at most USTAR_NAME_BYTES bytes, and a prefix of at most
# USTAR_PREFIX_BYTES bytes before a "/" that joins them. A path that fits neither way cannot be archived.
USTAR_NAME_BYTES: Final = 100
USTAR_PREFIX_BYTES: Final = 155


def fits_ustar_name(path: str) -> bool:
    """Whether ``path``, in ASCII, is a ustar name of at most ``USTAR_NAME_BYTES`` bytes, or has a "/" with at most
    ``USTAR_PREFIX_BYTES`` bytes before it and at most ``USTAR_NAME_BYTES`` after it."""
    if len(path) <= USTAR_NAME_BYTES:
        return True
    return any(
        slash <= USTAR_PREFIX_BYTES and len(path) - slash - 1 <= USTAR_NAME_BYTES
        for slash in (index for index, character in enumerate(path) if character == "/")
    )


def is_inside_another(path: str, paths: frozenset[str]) -> bool:
    """Whether a shorter path of ``paths`` is a folder ``path`` lies in: each prefix of ``path`` that ends before a "/"
    is looked up, walking its "/" positions."""
    slash = path.find("/")
    while slash != -1:
        if path[:slash] in paths:
            return True
        slash = path.find("/", slash + 1)
    return False
