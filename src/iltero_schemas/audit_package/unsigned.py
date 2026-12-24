"""Building and reading the statement of an unsigned audit package.

An unsigned audit package lists the same kind of files as a signed one, but no key signs its list. Its statement is
plain canonical JSON (RFC 8785), kept as ``UNSIGNED_STATEMENT_FILE_NAME``, with its own predicate type, so no single
edit turns it into the statement of a signed package or the other way round. It lists only files under ``runs/`` and
``run-lists/``: a file the server added elsewhere has no signature to cover it. Neither statement file may be listed.

The server calls ``unsigned_audit_package_payload`` with the files of the archive and the predicate; a reader calls
``read_unsigned_audit_package_statement``. Reading checks the payload's size and its count of objects first, then
reads it strictly, and accepts only the exact canonical JSON of a statement. Nothing is verified: a reader relies on
the statement only for the list of files and the package's own words, never as the server's signed word.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from pydantic import ValidationError

from iltero_schemas.audit_package.envelope import MAX_UNSIGNED_AUDIT_PACKAGE_PAYLOAD_BYTES
from iltero_schemas.audit_package.reasons import (
    PATH_OUTSIDE_THE_UNSIGNED_PACKAGE_LAYOUT,
    PAYLOAD_NOT_AN_UNSIGNED_AUDIT_PACKAGE,
    PAYLOAD_NOT_CANONICAL,
    TOO_LARGE,
    AuditPackageError,
)
from iltero_schemas.canonical.common.encoding import canonical_bytes, digest
from iltero_schemas.models.common.archive_names import RUN_LISTS_FOLDER, RUNS_FOLDER
from iltero_schemas.models.common.audit_package import (
    MAX_AUDIT_PACKAGE_FILES,
    UNSIGNED_AUDIT_PACKAGE_PREDICATE_TYPE,
    PackageFile,
    UnsignedAuditPackagePredicate,
    UnsignedAuditPackageStatement,
)
from iltero_schemas.models.common.in_toto import STATEMENT_TYPE
from iltero_schemas.models.common.strict_json import strict_json

__all__ = [
    "MAX_UNSIGNED_AUDIT_PACKAGE_PAYLOAD_OBJECTS",
    "ReadUnsignedAuditPackageStatement",
    "UnsignedAuditPackagePayload",
    "read_unsigned_audit_package_statement",
    "unsigned_audit_package_payload",
    "unsigned_statement_payload",
]

# The most "{" bytes a payload may hold. A listed file is written as three objects (the file, its digest and its
# annotations) and the statement and its predicate as two more. No field of a valid statement holds a brace, so the
# largest valid statement holds three per file and two more, and the limit leaves two to spare. A reader counts the
# bytes before it parses, so a payload made only of braces cannot make the parser nest or allocate for as long as the
# size limit allows.
MAX_UNSIGNED_AUDIT_PACKAGE_PAYLOAD_OBJECTS: Final = MAX_AUDIT_PACKAGE_FILES * 3 + 4
_NOT_AN_UNSIGNED_STATEMENT = "the payload is not an unsigned audit package statement this contract reads"
_LAYOUT_SENTENCE = "an unsigned audit package lists only files under runs/ and run-lists/, and neither statement file"


@dataclass(frozen=True)
class UnsignedAuditPackagePayload:
    """An unsigned audit package statement ready to be kept: the statement, its payload bytes and the sha256 digest of
    the payload."""

    statement: UnsignedAuditPackageStatement
    payload: bytes
    digest: str


@dataclass(frozen=True)
class ReadUnsignedAuditPackageStatement:
    """An unsigned audit package statement a reader read: the statement, its payload bytes and their digest. No key
    signed it, so nothing in it is the server's signed word."""

    statement: UnsignedAuditPackageStatement
    payload: bytes
    digest: str


def unsigned_statement_payload(statement: UnsignedAuditPackageStatement) -> bytes:
    """The payload of ``statement``: the canonical JSON (RFC 8785) of its JSON form."""
    return canonical_bytes(statement.model_dump(mode="json", by_alias=True))


def _check_layout(statement: UnsignedAuditPackageStatement) -> None:
    """Raise ``AuditPackageError`` (``path_outside_the_unsigned_package_layout``) when the statement lists a file that
    is not under ``runs/`` or ``run-lists/``; that includes both statement files, which sit at the top."""
    if any(file.name.split("/", 1)[0] not in (RUNS_FOLDER, RUN_LISTS_FOLDER) for file in statement.subject):
        raise AuditPackageError(PATH_OUTSIDE_THE_UNSIGNED_PACKAGE_LAYOUT, _LAYOUT_SENTENCE)


def unsigned_audit_package_payload(
    files: Sequence[PackageFile], predicate: UnsignedAuditPackagePredicate
) -> UnsignedAuditPackagePayload:
    """The unsigned audit package statement of ``files``, every file of the archive but the statement, and
    ``predicate``, as the bytes to keep.

    Raises ``pydantic.ValidationError`` when the two do not make a statement a reader reads, and ``AuditPackageError``
    when a listed file is outside the layout (``path_outside_the_unsigned_package_layout``) or the payload is larger
    than a reader reads (``too_large``).
    """
    statement = UnsignedAuditPackageStatement.model_validate(
        {
            "_type": STATEMENT_TYPE,
            "subject": [file.model_dump(mode="json") for file in files],
            "predicateType": UNSIGNED_AUDIT_PACKAGE_PREDICATE_TYPE,
            "predicate": predicate.model_dump(mode="json"),
        }
    )
    _check_layout(statement)
    payload = unsigned_statement_payload(statement)
    _check_size(payload)
    _check_object_count(payload)
    return UnsignedAuditPackagePayload(statement, payload, digest(payload))


def _check_size(payload: bytes) -> None:
    if len(payload) > MAX_UNSIGNED_AUDIT_PACKAGE_PAYLOAD_BYTES:
        raise AuditPackageError(
            TOO_LARGE,
            f"an unsigned audit package statement is larger than the {MAX_UNSIGNED_AUDIT_PACKAGE_PAYLOAD_BYTES} bytes "
            "a reader reads",
        )


def _check_object_count(payload: bytes) -> None:
    if payload.count(b"{") > MAX_UNSIGNED_AUDIT_PACKAGE_PAYLOAD_OBJECTS:
        raise AuditPackageError(PAYLOAD_NOT_AN_UNSIGNED_AUDIT_PACKAGE, _NOT_AN_UNSIGNED_STATEMENT)


def read_unsigned_audit_package_statement(payload: bytes) -> ReadUnsignedAuditPackageStatement:
    """The unsigned audit package statement ``payload`` holds, which must be exactly its canonical JSON; raises
    ``AuditPackageError`` otherwise. The size and the count of objects are checked before the payload is parsed. It
    verifies nothing: no key signed the statement."""
    _check_size(payload)
    _check_object_count(payload)
    try:
        statement = UnsignedAuditPackageStatement.model_validate(
            strict_json(payload, "an unsigned audit package statement's payload")
        )
        canonical = unsigned_statement_payload(statement)
    except (ValueError, ValidationError, UnicodeError, RecursionError):
        # Whatever fails while reading the payload, such as a lone surrogate with no canonical form, refuses it.
        raise AuditPackageError(PAYLOAD_NOT_AN_UNSIGNED_AUDIT_PACKAGE, _NOT_AN_UNSIGNED_STATEMENT) from None
    if canonical != payload:
        raise AuditPackageError(
            PAYLOAD_NOT_CANONICAL, "the payload is not the canonical JSON (RFC 8785) of its unsigned statement"
        )
    _check_layout(statement)
    return ReadUnsignedAuditPackageStatement(statement, payload, digest(payload))
