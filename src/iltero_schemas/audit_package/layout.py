"""Where the files the contract defines sit in an audit package's archive.

The archive's first file is the statement (``STATEMENT_FILE_NAME``, or ``UNSIGNED_STATEMENT_FILE_NAME`` for an unsigned
package), the one file it does not list. Under
``RUNS_FOLDER`` each run that ended in the period has a folder named by its run id, holding the run's statement
(``RUN_STATEMENT_FILE_NAME``) and, under ``units/<unit>/``, the record of each unit the statement names as its subject
(``RECORD_FILE_NAME``)::

    runs/<run id>/run-statement.json
    runs/<run id>/units/<unit>/car.json

``units/<unit>/car.json`` is the record the package reports on for the unit: the one the run statement names as the
unit's subject, which must be readable from the listed paths alone, before the run statement is read. Every other
record the run statement accepts for the unit (the ones that count at its earlier stages and the ones a later attempt
replaced) is kept under ``OTHER_RECORDS_FOLDER`` in the run's folder, outside ``units/``, the only folder a record may
cite files in (a record cites only paths that start ``units/<unit>/``), each told apart by its digest
(``other_record_path``)::

    runs/<run id>/other-records/<unit>/<64 lowercase hex digits of the file's sha256>.json

A record that is only compared with the unit's other records is never reported on, so it need not be found before
the run statement is read. A file there is named by the digest of its own bytes, which is the digest the run
statement lists the record by.

A server may add a timestamp of the run statement beside it, ``RUN_STATEMENT_TIMESTAMP_FILE_NAME``, directly in the
run's folder (``runs/<run id>/run-statement.tsr``). No record cites it, and no other file is let off that way. This
version reads no such file.

The files a record cites are at the paths the record names them by, counted from its run's folder
``runs/<run id>/``, not from the record's own folder.

A reader may also be given the files beside the package. They are keyed as a store keeps them, so a listing of the
store shows each file's name: the run, the file's digest, then the file's path as the record cites it
(``cited_file_store_key``), or ``car.json`` for a record (``record_store_key``)::

    <run id>/<64 lowercase hex digits of the file's sha256>/<path the record cites>
    <run id>/<64 lowercase hex digits of the file's sha256>/car.json

The path is the raw relative path of the record, never encoded. A file at the right digest but at another path is not
the file asked for: it is not given.

Under ``RUN_LISTS_FOLDER`` each month of the package's period that has a run list holds its envelope, named by its
month::

    run-lists/<YYYY-MM>.json

The contract names no other file. Every path outside ``RUNS_FOLDER`` and ``RUN_LISTS_FOLDER`` is a file the server
added, whatever it holds, in a signed package; an unsigned package lists no such file.
"""

from __future__ import annotations

import re

from iltero_schemas.models.common.archive_names import (
    OTHER_RECORDS_FOLDER,
    RECORD_FILE_NAME,
    RUN_LISTS_FOLDER,
    RUNS_FOLDER,
    UNITS_FOLDER,
)
from iltero_schemas.models.common.audit_package import STATEMENT_FILE_NAME, UNSIGNED_STATEMENT_FILE_NAME
from iltero_schemas.models.common.run_list import month_label
from iltero_schemas.statement.envelope import RUN_STATEMENT_FILE_NAME, RUN_STATEMENT_TIMESTAMP_FILE_NAME

__all__ = [
    "OTHER_RECORDS_FOLDER",
    "RECORD_FILE_NAME",
    "RUNS_FOLDER",
    "RUN_LISTS_FOLDER",
    "RUN_STATEMENT_FILE_NAME",
    "RUN_STATEMENT_TIMESTAMP_FILE_NAME",
    "STATEMENT_FILE_NAME",
    "UNITS_FOLDER",
    "UNSIGNED_STATEMENT_FILE_NAME",
    "cited_file_store_key",
    "digest_named_by_other_record_file",
    "other_record_path",
    "record_path",
    "record_store_key",
    "run_list_path",
    "run_statement_path",
]

_DIGEST = re.compile(r"sha256:([0-9a-f]{64})")
_OTHER_RECORD_FILE_NAME = re.compile(r"([0-9a-f]{64})\.json")


def _store_key(run_id: str, digest: str, path: str) -> str:
    found = _DIGEST.fullmatch(digest)
    if found is None:
        raise RuntimeError("a stored file's digest is sha256: and 64 lowercase hex digits")
    return f"{run_id}/{found.group(1)}/{path}"


def cited_file_store_key(run_id: str, digest: str, path: str) -> str:
    """The key a cited file is given by beside a package: ``<run id>/<hex>/<path>``, where ``hex`` is ``digest``
    without its ``sha256:`` prefix and ``path`` is the path the record cites, written as it is, never encoded. ``path``
    must be one the record model accepted (a ``MemberPath``): it is not checked again here, and never shortened or
    encoded. Raises ``RuntimeError`` for a digest that is not ``sha256:`` and 64 lowercase hex digits."""
    return _store_key(run_id, digest, path)


def record_store_key(run_id: str, digest: str) -> str:
    """The key a record is given by beside a package: ``<run id>/<hex>/car.json``. Raises ``RuntimeError`` for a digest
    that is not ``sha256:`` and 64 lowercase hex digits."""
    return _store_key(run_id, digest, RECORD_FILE_NAME)


def run_statement_path(run_id: str) -> str:
    """The path of the statement of the run ``run_id``. It is checked only when it is read as a ``PackageFile``."""
    return f"{RUNS_FOLDER}/{run_id}/{RUN_STATEMENT_FILE_NAME}"


def record_path(run_id: str, unit: str) -> str:
    """The path of the record of ``unit`` in the run ``run_id``. It is checked only when it is read as a
    ``PackageFile``."""
    return f"{RUNS_FOLDER}/{run_id}/{UNITS_FOLDER}/{unit}/{RECORD_FILE_NAME}"


def other_record_path(run_id: str, unit: str, digest: str) -> str:
    """The path of the other accepted record of ``unit`` in the run ``run_id`` whose digest is ``digest``:
    ``runs/<run id>/other-records/<unit>/<hex>.json``, where ``hex`` is ``digest`` without its ``sha256:`` prefix. It is
    checked only when it is read as a ``PackageFile``. Raises ``RuntimeError`` for a digest that is not ``sha256:`` and
    64 lowercase hex digits."""
    found = _DIGEST.fullmatch(digest)
    if found is None:
        raise RuntimeError("an accepted record's digest is sha256: and 64 lowercase hex digits")
    return f"{RUNS_FOLDER}/{run_id}/{OTHER_RECORDS_FOLDER}/{unit}/{found.group(1)}.json"


def digest_named_by_other_record_file(file_name: str) -> str | None:
    """The digest (``sha256:`` and 64 lowercase hex digits) the file name ``file_name`` of a file in an other-records
    unit folder names, or None when the name is not 64 lowercase hex digits and ``.json``."""
    found = _OTHER_RECORD_FILE_NAME.fullmatch(file_name)
    return None if found is None else f"sha256:{found.group(1)}"


def run_list_path(period_start: str) -> str:
    """The path of the run list of the month that starts at ``period_start`` (a ``MonthStart``): ``run-lists/<YYYY-MM>
    .json``. It is checked only when it is read as a ``PackageFile``."""
    return f"{RUN_LISTS_FOLDER}/{month_label(period_start)}.json"
