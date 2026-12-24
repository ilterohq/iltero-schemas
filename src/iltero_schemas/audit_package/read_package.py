"""The audit package a reader read, of either kind, as the rest of the contract takes it.

A reader reads a signed audit package with ``archive.read_audit_package``, which verifies the statement's signature, or
an unsigned one with ``archive.read_unsigned_audit_package``, which has no signature to verify. Each gives a
``ReadAuditPackage``. Whether it is signed (``ReadAuditPackage.signed``) is not a field a caller sets: it is true when
the package is built from a ``VerifiedAuditPackageStatement``, which only ``verify_audit_package_statement`` is meant
to build, and a statement of the unsigned kind is never accepted in its place. The runs, the population, the
population table and the period report take a ``ReadAuditPackage``; the files the server added (``runs.server_files``)
are for the signed kind only and take the verified statement, and the comparison with a re-issue
(``audit_package_reissue_differences``) takes the re-issued signed statement.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from iltero_schemas.audit_package.unsigned import ReadUnsignedAuditPackageStatement
from iltero_schemas.audit_package.verify import VerifiedAuditPackageStatement
from iltero_schemas.models.common.audit_package import (
    AuditPackageDescription,
    AuditPackageStatement,
    UnsignedAuditPackageStatement,
)

__all__ = ["ReadAuditPackage"]


@dataclass(frozen=True)
class ReadAuditPackage:
    """An audit package whose statement a reader read: ``source`` is the signed statement after its signature verified
    (``VerifiedAuditPackageStatement``, holding an ``AuditPackageStatement``), or the unsigned statement as read
    (``ReadUnsignedAuditPackageStatement``, holding an ``UnsignedAuditPackageStatement``); any other pairing raises
    ``TypeError``. No file of the archive is checked here: each file's digest and size are checked against the
    statement separately."""

    source: VerifiedAuditPackageStatement[Any] | ReadUnsignedAuditPackageStatement

    def __post_init__(self) -> None:
        source = self.source
        signed_source = isinstance(source, VerifiedAuditPackageStatement) and isinstance(
            source.statement, AuditPackageStatement
        )
        unsigned_source = isinstance(source, ReadUnsignedAuditPackageStatement) and isinstance(
            source.statement, UnsignedAuditPackageStatement
        )
        if not (signed_source or unsigned_source):
            raise TypeError("an audit package is read from a verified signed statement or an unsigned statement")

    @property
    def signed(self) -> bool:
        """Whether the package's statement is signed: true when the source is a ``VerifiedAuditPackageStatement``."""
        return isinstance(self.source, VerifiedAuditPackageStatement)

    @property
    def statement(self) -> AuditPackageStatement | UnsignedAuditPackageStatement:
        """The statement, which lists the files of the archive."""
        return self.source.statement

    @property
    def predicate(self) -> AuditPackageDescription:
        """What the statement says of the package: its id, server, organization, period and issue time."""
        return self.source.statement.predicate

    @property
    def digest(self) -> str:
        """The sha256 digest of the statement's payload."""
        return self.source.digest

    @property
    def verified(self) -> VerifiedAuditPackageStatement[Any]:
        """The verified signed statement; raises ``RuntimeError`` for an unsigned package, which has none."""
        if not isinstance(self.source, VerifiedAuditPackageStatement):
            raise RuntimeError("an unsigned audit package has no verified statement")
        return self.source
