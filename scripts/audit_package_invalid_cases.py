"""The audit package statements the model refuses, for ``refresh_vectors.py``: each case changes the sample package's
statement (``audit_packages/statements/valid.json``) and is not signed, since the model reads a payload, not an
envelope. ``cases`` gives each with the model's message, and refuses to give any case that is not refused with the
message the table below names for it."""

from __future__ import annotations

import base64
import copy
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from iltero_schemas.models.common.audit_package import (
    MAX_AUDIT_PACKAGE_PERIOD_MONTHS,
    MAX_AUDIT_PACKAGE_UNPACKED_BYTES,
    STATEMENT_FILE_NAME,
    UNSIGNED_STATEMENT_FILE_NAME,
    AuditPackageStatement,
)

Edit = Callable[[dict[str, Any]], None]
DIGEST = "0" * 64
PLAIN_NAMES = "a listed path is a relative path of plain names, with no '..' and no leading '/'"
USTAR = (
    "a listed path is at most 100 bytes, or split at a '/' into at most 155 bytes before it and at most 100 after it"
)
DEVICE = "a listed path holds a name Windows reserves for a device, or a part that ends in a dot"
OWN_STATEMENT = "an audit package does not list its own statement"


def _files(*names: str, size: int = 1) -> Edit:
    def edit(document: dict[str, Any]) -> None:
        document["subject"] = [
            {"name": name, "digest": {"sha256": DIGEST}, "annotations": {"size": size}} for name in names
        ]

    return edit


def _predicate(**fields: str) -> Edit:
    def edit(document: dict[str, Any]) -> None:
        document["predicate"].update(fields)

    return edit


def _sizes(*sizes: int) -> Edit:
    def edit(document: dict[str, Any]) -> None:
        document["subject"] = [
            {"name": f"f{index}", "digest": {"sha256": DIGEST}, "annotations": {"size": size}}
            for index, size in enumerate(sizes)
        ]

    return edit


# Each case: its name, its change to the sample statement, and the message the model refuses it with.
TABLE: list[tuple[str, Edit, str]] = [
    (
        "period_ending_before_it_starts",
        _predicate(period_end="2026-09-01T00:00:00Z"),
        "an audit package's period ends after it starts",
    ),
    (
        "period_of_no_length",
        _predicate(period_end="2026-10-01T00:00:00Z"),
        "an audit package's period ends after it starts",
    ),
    (
        "period_of_more_calendar_months_than_a_package_covers",
        _predicate(
            period_start="2016-01-01T00:00:00Z", period_end="2026-02-01T00:00:00Z", issued_at="2026-02-01T00:00:00Z"
        ),
        f"an audit package's period touches at most {MAX_AUDIT_PACKAGE_PERIOD_MONTHS} calendar months",
    ),
    (
        "issued_before_the_period_ends",
        _predicate(issued_at="2026-10-31T00:00:00Z"),
        "an audit package is issued after its period ends",
    ),
    ("files_not_sorted_by_path", _files("b", "a"), "an audit package lists each file once, sorted by path"),
    ("file_listed_twice", _files("a", "a"), "an audit package lists each file once, sorted by path"),
    (
        "files_over_the_unpacked_size",
        _sizes(MAX_AUDIT_PACKAGE_UNPACKED_BYTES, 1),
        f"an audit package's files come to at most {MAX_AUDIT_PACKAGE_UNPACKED_BYTES} bytes",
    ),
    ("path_with_a_leading_slash", _files("/a"), PLAIN_NAMES),
    ("path_leaving_the_package", _files("a/../b"), PLAIN_NAMES),
    ("path_with_an_empty_part", _files("a//b"), PLAIN_NAMES),
    ("path_with_a_space", _files("a b"), PLAIN_NAMES),
    ("path_with_a_last_part_over_100_bytes", _files("a/" + "b" * 101), USTAR),
    ("path_with_a_prefix_over_155_bytes", _files("a" * 156 + "/b"), USTAR),
    ("path_naming_a_windows_device", _files("con"), DEVICE),
    ("path_naming_a_windows_device_with_an_extension", _files("a/NUL.txt"), DEVICE),
    ("path_with_a_part_ending_in_a_dot", _files("a./b"), DEVICE),
    ("paths_differing_only_by_letter_case", _files("a/B", "a/b"), "two listed paths differ only by letter case"),
    ("path_that_is_the_folder_of_another", _files("a", "a/b"), "a listed path is the folder of another listed path"),
    ("path_naming_the_statement", _files(STATEMENT_FILE_NAME), OWN_STATEMENT),
    ("path_naming_the_unsigned_statement", _files(UNSIGNED_STATEMENT_FILE_NAME), OWN_STATEMENT),
    ("path_naming_the_statement_in_another_letter_case", _files("Audit-Package-Statement.json"), OWN_STATEMENT),
    ("path_inside_a_folder_named_like_the_statement", _files(f"{STATEMENT_FILE_NAME}/a"), OWN_STATEMENT),
    (
        "path_naming_the_runs_folder_in_another_letter_case",
        _files("Runs/a"),
        "a listed path names the runs folder in another letter case",
    ),
    (
        "path_directly_inside_the_runs_folder",
        _files("runs/stray.json"),
        "a listed path inside the runs folder lies in a run's folder: after runs it names the run's id and a file",
    ),
]


def _base(folder: Path) -> dict[str, Any]:
    envelope = json.loads((folder / "statements" / "valid.json").read_bytes())
    document: dict[str, Any] = json.loads(base64.b64decode(envelope["payload"]))
    return document


def cases(folder: Path) -> list[dict[str, Any]]:
    """The cases, each with its statement and the message the model refuses it with. ``folder`` is
    ``vectors/audit_packages``. Raises ``ValueError`` for a case the model refuses with another message, or accepts."""
    base = _base(folder)
    written = []
    for name, edit, expected in TABLE:
        document = copy.deepcopy(base)
        edit(document)
        try:
            AuditPackageStatement.model_validate(document)
        except ValidationError as error:
            message = str(error.errors()[0]["msg"]).removeprefix("Value error, ")
        else:
            raise ValueError(f"the model accepts the case {name}")
        if message != expected:
            raise ValueError(f"the case {name} is refused with {message!r}, not {expected!r}")
        written.append({"name": name, "statement": document, "message": message})
    return written
