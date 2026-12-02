"""Verifying an audit package statement: its envelope, its key, its signature and its payload.

``verify_audit_package_statement`` reads the envelope strictly, takes the key its signature names from the trust set,
for the ``audit_package`` purpose only, refuses a revoked key (a retired key still verifies what it signed), verifies
the signature with the reader's ``SignatureCheck``, and only then reads the payload: an audit package statement, read
strictly, whose bytes are exactly its canonical JSON (RFC 8785). The server the package names must be the server the key
belongs to, and the package must say it was issued while the key was valid: no earlier than its status began and, for a
retired key, no later than it was retired (a signature carries no trusted time, so this is a check of consistency only).

It checks no file of the archive: each file's digest and size are checked against the statement separately. It compares
the package's ``organization_id`` and period with nothing; the caller checks that they are the audit it asked for.

A package re-issued because its key was revoked (``replaces.reason`` is ``signing_key_revoked``) is accepted only when
the key of the package it replaces is another key of the trust set, of the audit package purpose and of the same
server, not retired or revoked before the period ended (a re-issue keeps the period, and the package it replaces was
issued after the period ended), and revoked no later than the re-issue. A later key may then sign for an earlier
period. For a package built again (``rebuilt``), nothing about the replaced package or its key is checked here:
``replaces.key_id`` and ``replaces.digest`` are the server's statement. A rebuilt package does not withdraw the one it
replaces, and nothing in that package says it was replaced. A reader holding the older package compares the two with
``reissue.audit_package_reissue_differences``.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Generic, TypeVar, cast

from iltero_schemas.audit_package.envelope import read_envelope
from iltero_schemas.audit_package.payload import read_audit_package_statement
from iltero_schemas.audit_package.reasons import (
    KEY_NOT_TRUSTED,
    KEY_NOT_VALID_AT_THE_ISSUE,
    KEY_OF_ANOTHER_PURPOSE,
    KEY_OF_ANOTHER_SERVER,
    KEY_REVOKED,
    REISSUED_BEFORE_THE_REVOCATION,
    REISSUED_BY_THE_REPLACED_KEY,
    REPLACED_KEY_NOT_REVOKED,
    REPLACED_KEY_NOT_TRUSTED,
    REPLACED_KEY_OF_ANOTHER_PURPOSE,
    REPLACED_KEY_OF_ANOTHER_SERVER,
    REPLACED_KEY_RETIRED_BEFORE_THE_PERIOD_ENDED,
    SIGNATURE_INVALID,
    AuditPackageError,
)
from iltero_schemas.canonical.common.encoding import digest
from iltero_schemas.envelope import dsse_signing_input
from iltero_schemas.models.common.audit_package import (
    AuditPackageReplacement,
    AuditPackageStatement,
)
from iltero_schemas.models.common.fields import nanoseconds_between
from iltero_schemas.trust import (
    KeyNotHeldError,
    KeyOfAnotherPurposeError,
    SignatureCheck,
    SigningKey,
    key_of_purpose,
    key_valid_at,
)

Key = TypeVar("Key", bound=SigningKey)


@dataclass(frozen=True)
class VerifiedAuditPackageStatement(Generic[Key]):
    """An audit package statement whose signature verified: the statement, its payload bytes, its digest (the sha256
    digest of the payload), and the key of the trust set that signed it. No file of the archive is checked: each file's
    digest and size are checked against the statement separately."""

    statement: AuditPackageStatement
    payload: bytes
    digest: str
    key: Key


def verify_audit_package_statement(
    data: bytes, keys: Mapping[str, Key], signature_check: SignatureCheck
) -> VerifiedAuditPackageStatement[Key]:
    """The audit package statement in the envelope ``data``, verified against the trust set ``keys`` (``SIGNING_KEYS``,
    or ``trust.trusted_keys`` with an operator's file) with ``signature_check``.

    Raises ``AuditPackageError`` with the reason code of the first rule that fails.
    """
    envelope = read_envelope(data)
    try:
        key = cast(Key, key_of_purpose(keys, envelope.key_id, "audit_package"))
    except KeyNotHeldError:
        raise AuditPackageError(KEY_NOT_TRUSTED, "the audit package's key is not one the trust set holds") from None
    except KeyOfAnotherPurposeError:
        raise AuditPackageError(
            KEY_OF_ANOTHER_PURPOSE, "the audit package's key is trusted for another purpose than audit packages"
        ) from None
    if not key.can_verify:
        raise AuditPackageError(
            KEY_REVOKED,
            "the audit package's key is revoked, so nothing it signed is trusted; a re-issued audit package may exist "
            "for this period",
        )
    if not signature_check(key.public_key_der, dsse_signing_input(envelope.payload), envelope.signature):
        raise AuditPackageError(SIGNATURE_INVALID, "the audit package's signature does not verify with its key")
    statement = read_audit_package_statement(envelope.payload)
    predicate = statement.predicate
    if predicate.server != key.server:
        raise AuditPackageError(
            KEY_OF_ANOTHER_SERVER, "the audit package's key belongs to another server than the one that built it"
        )
    if not key_valid_at(key, predicate.issued_at):
        raise AuditPackageError(
            KEY_NOT_VALID_AT_THE_ISSUE,
            "the audit package says it was issued before its key's status began or after its key was retired",
        )
    if predicate.replaces is not None and predicate.replaces.reason == "signing_key_revoked":
        _check_replaced_key(predicate.replaces, predicate.period_end, predicate.issued_at, key, keys)
    return VerifiedAuditPackageStatement(statement, envelope.payload, digest(envelope.payload), key)


def _check_replaced_key(
    replaces: AuditPackageReplacement, period_end: str, issued_at: str, key: SigningKey, keys: Mapping[str, SigningKey]
) -> None:
    """Raise ``AuditPackageError`` unless a package of a period that ended at ``period_end``, issued at ``issued_at``
    with ``key`` to replace ``replaces`` for a revoked key holds against the trust set ``keys`` (see the module's
    description). The replaced key's revocation time is always checked: a replaced key that names none is refused."""
    if replaces.key_id == key.key_id:
        raise AuditPackageError(
            REISSUED_BY_THE_REPLACED_KEY,
            "the re-issued audit package is signed with the key of the audit package it replaces",
        )
    try:
        replaced = key_of_purpose(keys, replaces.key_id, "audit_package")
    except KeyNotHeldError:
        raise AuditPackageError(
            REPLACED_KEY_NOT_TRUSTED, "the key of the audit package it replaces is not one the trust set holds"
        ) from None
    except KeyOfAnotherPurposeError:
        raise AuditPackageError(
            REPLACED_KEY_OF_ANOTHER_PURPOSE,
            "the key of the audit package it replaces is trusted for another purpose than audit packages",
        ) from None
    if replaced.server != key.server:
        raise AuditPackageError(
            REPLACED_KEY_OF_ANOTHER_SERVER, "the key of the audit package it replaces belongs to another server"
        )
    if replaced.status != "revoked":
        raise AuditPackageError(
            REPLACED_KEY_NOT_REVOKED,
            "the key of the audit package it replaces is not revoked, so that audit package still stands",
        )
    # The replaced package was issued after the period ended, so its key was neither retired nor revoked before then.
    signing_ended_at = replaced.retired_at or replaced.revoked_at
    if signing_ended_at is not None and nanoseconds_between(period_end, signing_ended_at) < 0:
        raise AuditPackageError(
            REPLACED_KEY_RETIRED_BEFORE_THE_PERIOD_ENDED,
            "the key of the audit package it replaces was retired or revoked before the package's period ended",
        )
    if replaced.revoked_at is None or nanoseconds_between(replaced.revoked_at, issued_at) < 0:
        raise AuditPackageError(
            REISSUED_BEFORE_THE_REVOCATION,
            "the re-issued audit package says it was issued before the key it replaces was revoked",
        )
