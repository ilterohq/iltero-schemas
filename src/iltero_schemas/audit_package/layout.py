"""Where the files the contract defines sit in an audit package's archive.

The archive's first file is the statement (``STATEMENT_FILE_NAME``), the one file it does not list. Under
``RUNS_FOLDER`` each run that ended in the period has a folder named by its run id, holding the run's statement
(``RUN_STATEMENT_FILE_NAME``) and, under ``units/<unit>/``, the record of each unit the statement lists as accepted
(``RECORD_FILE_NAME``)::

    runs/<run id>/run-statement.json
    runs/<run id>/units/<unit>/car.json

A server may add a timestamp of the run statement beside it, ``RUN_STATEMENT_TIMESTAMP_FILE_NAME``, directly in the
run's folder (``runs/<run id>/run-statement.tsr``). No record cites it, and no other file is let off that way. This
version reads no such file.

The files a record cites are at the paths the record names them by, counted from its run's folder
``runs/<run id>/``, not from the record's own folder.

A reader may also be given the cited files beside the package. They are keyed as a store keeps them, flat for each
run and named by the file's digest (``cited_file_store_key``)::

    <run id>/<64 lowercase hex digits of the file's sha256>

Under ``RUN_LISTS_FOLDER`` each month of the package's period that has a run list holds its envelope, named by its
month::

    run-lists/<YYYY-MM>.json

The contract names no other file. Every path outside ``RUNS_FOLDER`` and ``RUN_LISTS_FOLDER`` is a file the server
added, whatever it holds.
"""

from __future__ import annotations

import re

from iltero_schemas.models.common.archive_names import (
    RECORD_FILE_NAME,
    RUN_LISTS_FOLDER,
    RUNS_FOLDER,
    UNITS_FOLDER,
)
from iltero_schemas.models.common.audit_package import STATEMENT_FILE_NAME
from iltero_schemas.models.common.run_list import month_label
from iltero_schemas.statement.envelope import RUN_STATEMENT_FILE_NAME, RUN_STATEMENT_TIMESTAMP_FILE_NAME

__all__ = [
    "RECORD_FILE_NAME",
    "RUNS_FOLDER",
    "RUN_LISTS_FOLDER",
    "RUN_STATEMENT_FILE_NAME",
    "RUN_STATEMENT_TIMESTAMP_FILE_NAME",
    "STATEMENT_FILE_NAME",
    "UNITS_FOLDER",
    "cited_file_store_key",
    "record_path",
    "run_list_path",
    "run_statement_path",
]

_DIGEST = re.compile(r"sha256:([0-9a-f]{64})")


def cited_file_store_key(run_id: str, digest: str) -> str:
    """The key a cited file is given by beside a package: ``<run id>/<hex>``, where ``hex`` is ``digest`` without its
    ``sha256:`` prefix. Raises ``RuntimeError`` for a digest that is not ``sha256:`` and 64 lowercase hex digits."""
    found = _DIGEST.fullmatch(digest)
    if found is None:
        raise RuntimeError("a cited file's digest is sha256: and 64 lowercase hex digits")
    return f"{run_id}/{found.group(1)}"


def run_statement_path(run_id: str) -> str:
    """The path of the statement of the run ``run_id``. It is checked only when it is read as a ``PackageFile``."""
    return f"{RUNS_FOLDER}/{run_id}/{RUN_STATEMENT_FILE_NAME}"


def record_path(run_id: str, unit: str) -> str:
    """The path of the record of ``unit`` in the run ``run_id``. It is checked only when it is read as a
    ``PackageFile``."""
    return f"{RUNS_FOLDER}/{run_id}/{UNITS_FOLDER}/{unit}/{RECORD_FILE_NAME}"


def run_list_path(period_start: str) -> str:
    """The path of the run list of the month that starts at ``period_start`` (a ``MonthStart``): ``run-lists/<YYYY-MM>
    .json``. It is checked only when it is read as a ``PackageFile``."""
    return f"{RUN_LISTS_FOLDER}/{month_label(period_start)}.json"
