"""Building the payload a server signs for an audit package, and reading one back.

The server's signing worker calls ``audit_package_payload`` with the files of the archive and the predicate, and signs
the result's ``signing_input``; it never signs a payload it was handed. A reader reads a payload with
``read_audit_package_statement``, which accepts only the exact canonical JSON (RFC 8785) of a statement, so no two
readers read different content.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from pydantic import ValidationError

from iltero_schemas.audit_package.envelope import check_payload_size
from iltero_schemas.audit_package.reasons import PAYLOAD_NOT_AN_AUDIT_PACKAGE, PAYLOAD_NOT_CANONICAL, AuditPackageError
from iltero_schemas.canonical.common.encoding import canonical_bytes, digest
from iltero_schemas.models.common.audit_package import (
    AUDIT_PACKAGE_PREDICATE_TYPE,
    AuditPackagePredicate,
    AuditPackageStatement,
    PackageFile,
)
from iltero_schemas.models.common.in_toto import STATEMENT_TYPE
from iltero_schemas.models.common.strict_json import strict_json
from iltero_schemas.signing.envelope import dsse_signing_input

__all__ = ["AuditPackagePayload", "audit_package_payload", "read_audit_package_statement", "statement_payload"]


@dataclass(frozen=True)
class AuditPackagePayload:
    """An audit package statement ready to sign: the statement, its payload bytes, its digest, and the bytes the key
    signs."""

    statement: AuditPackageStatement
    payload: bytes
    digest: str
    signing_input: bytes


def statement_payload(statement: AuditPackageStatement) -> bytes:
    """The payload of ``statement``: the canonical JSON (RFC 8785) of its JSON form."""
    return canonical_bytes(statement.model_dump(mode="json", by_alias=True))


def audit_package_payload(files: Sequence[PackageFile], predicate: AuditPackagePredicate) -> AuditPackagePayload:
    """The audit package statement of ``files``, every file of the archive but the statement, and ``predicate``, as the
    bytes to sign.

    Raises ``pydantic.ValidationError`` when the two do not make an audit package statement a reader reads, and
    ``AuditPackageError`` (``too_large``) when its envelope would be larger than a reader reads.
    """
    statement = AuditPackageStatement.model_validate(
        {
            "_type": STATEMENT_TYPE,
            "subject": [file.model_dump(mode="json") for file in files],
            "predicateType": AUDIT_PACKAGE_PREDICATE_TYPE,
            "predicate": predicate.model_dump(mode="json"),
        }
    )
    payload = statement_payload(statement)
    check_payload_size(payload)
    return AuditPackagePayload(statement, payload, digest(payload), dsse_signing_input(payload))


def read_audit_package_statement(payload: bytes) -> AuditPackageStatement:
    """The audit package statement ``payload`` holds, which must be exactly its canonical JSON; raises
    ``AuditPackageError`` otherwise. It verifies nothing: a statement is relied on only after its signature verified."""
    try:
        statement = AuditPackageStatement.model_validate(strict_json(payload, "an audit package statement's payload"))
        canonical = statement_payload(statement)
    except (ValueError, ValidationError, UnicodeError, RecursionError):
        # Whatever fails while reading the payload, such as a lone surrogate with no canonical form, refuses it.
        raise AuditPackageError(
            PAYLOAD_NOT_AN_AUDIT_PACKAGE, "the envelope's payload is not an audit package statement this contract reads"
        ) from None
    if canonical != payload:
        raise AuditPackageError(
            PAYLOAD_NOT_CANONICAL, "the envelope's payload is not the canonical JSON (RFC 8785) of its statement"
        )
    return statement
