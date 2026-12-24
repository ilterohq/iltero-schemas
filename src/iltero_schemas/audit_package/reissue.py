"""Whether a re-issued audit package holds what the package it replaces held.

A server re-issues an audit package when the key that signed it is revoked, or when it builds the package for the same
period again. A re-issue keeps the package's id, server, organization and period. After a revoked key, it also keeps
the list of files; a rebuilt package may list other files. It is issued after the package it replaces. A rebuilt
package does not withdraw the package it replaces, and nothing in that package says it was replaced: the newer names
the older by its digest and key, and the older names nothing newer. A signer runs
``audit_package_reissue_differences`` before it signs a re-issue; a reader that holds the replaced package can run it
too.
"""

from __future__ import annotations

from dataclasses import dataclass

from iltero_schemas.audit_package.envelope import read_envelope
from iltero_schemas.audit_package.payload import read_audit_package_statement
from iltero_schemas.audit_package.reasons import (
    NOT_ISSUED_AFTER_THE_PACKAGE_IT_REPLACES,
    PREDICATE_DIFFERS,
    REPLACED_DIGEST_DIFFERS,
    REPLACED_KEY_DIFFERS,
    SUBJECTS_DIFFER,
)
from iltero_schemas.canonical.common.encoding import digest
from iltero_schemas.models.common.audit_package import AuditPackageStatement
from iltero_schemas.models.common.fields import nanoseconds_between

__all__ = ["AuditPackageReissueDifference", "KEPT_FIELDS", "audit_package_reissue_differences"]

# The fields of the predicate a re-issue keeps, in the predicate's order.
KEPT_FIELDS = ("package_id", "server", "organization_id", "period_start", "period_end")


@dataclass(frozen=True)
class AuditPackageReissueDifference:
    """One way a re-issued audit package is not a re-issue of the package it replaces: a code of
    ``reasons.REISSUE_DIFFERENCES``, and a sentence."""

    reason: str
    problem: str


def audit_package_reissue_differences(
    replaced_envelope: bytes, reissued: AuditPackageStatement
) -> list[AuditPackageReissueDifference]:
    """Every way ``reissued`` is not a re-issue of the statement in the envelope ``replaced_envelope``, in this order:
    the digest of the envelope's payload is not the one ``reissued`` replaces; the envelope's key is not the one it
    names; each field of the predicate a re-issue keeps (the package's id, server, organization, period start and
    period end) that differs; for a re-issue after a revoked key, the files differ; and ``reissued`` is not issued
    after the statement it replaces. Empty when it is one.

    It checks no signature. Raises ``AuditPackageError`` when ``replaced_envelope`` is not an audit package statement's
    envelope or its payload is not an audit package statement, and ``ValueError`` when ``reissued`` replaces no
    statement.
    """
    replaces = reissued.predicate.replaces
    if replaces is None:
        raise ValueError("the audit package given as a re-issue names no package it replaces")
    envelope = read_envelope(replaced_envelope)
    replaced = read_audit_package_statement(envelope.payload)
    found: list[AuditPackageReissueDifference] = []
    if digest(envelope.payload) != replaces.digest:
        found.append(
            AuditPackageReissueDifference(
                REPLACED_DIGEST_DIFFERS,
                "the audit package given is not the one the re-issued audit package replaces: its digest differs",
            )
        )
    if envelope.key_id != replaces.key_id:
        found.append(
            AuditPackageReissueDifference(
                REPLACED_KEY_DIFFERS,
                "the audit package given was signed with another key than the one the re-issued audit package names",
            )
        )
    found += [
        AuditPackageReissueDifference(
            PREDICATE_DIFFERS,
            f"the re-issued audit package's {field} differs from the audit package it replaces",
        )
        for field in KEPT_FIELDS
        if getattr(replaced.predicate, field) != getattr(reissued.predicate, field)
    ]
    if replaces.reason == "signing_key_revoked" and replaced.subject != reissued.subject:
        found.append(
            AuditPackageReissueDifference(
                SUBJECTS_DIFFER,
                "the audit package re-issued for a revoked key lists other files than the one it replaces",
            )
        )
    if nanoseconds_between(replaced.predicate.issued_at, reissued.predicate.issued_at) <= 0:
        found.append(
            AuditPackageReissueDifference(
                NOT_ISSUED_AFTER_THE_PACKAGE_IT_REPLACES,
                "the re-issued audit package is not issued after the audit package it replaces",
            )
        )
    return found
