"""The envelope an audit package statement is signed in: the contract's Dead Simple Signing Envelope (DSSE,
``iltero_schemas.signing.envelope``), read and written with the audit package's size cap and refused with
``AuditPackageError``.

A reader reads at most ``MAX_AUDIT_PACKAGE_STATEMENT_BYTES``, and a signer writes no larger envelope
(``check_payload_size``). The cap is not chosen by hand: it is the size of the envelope of a statement that lists
``MAX_AUDIT_PACKAGE_FILES`` files, each at the longest path and the largest size, with the largest predicate.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Final, get_args

from iltero_schemas.audit_package.reasons import AuditPackageError
from iltero_schemas.canonical.common.encoding import canonical_bytes
from iltero_schemas.models.common.audit_package import (
    AUDIT_PACKAGE_PREDICATE_TYPE,
    MAX_AUDIT_PACKAGE_FILES,
    MAX_AUDIT_PACKAGE_PATH_BYTES,
    MAX_AUDIT_PACKAGE_UNPACKED_BYTES,
    UNSIGNED_AUDIT_PACKAGE_PREDICATE_TYPE,
    AuditPackageReissueReason,
)
from iltero_schemas.models.common.in_toto import STATEMENT_TYPE
from iltero_schemas.signing import envelope as signed_envelope
from iltero_schemas.signing.envelope import Envelope, EnvelopeError, envelope_size, max_payload_bytes
from iltero_schemas.trust.keys import MAX_SERVER_NAME_LENGTH

__all__ = [
    "Envelope",
    "MAX_AUDIT_PACKAGE_PAYLOAD_BYTES",
    "MAX_AUDIT_PACKAGE_STATEMENT_BYTES",
    "MAX_UNSIGNED_AUDIT_PACKAGE_PAYLOAD_BYTES",
    "check_payload_size",
    "envelope",
    "largest_payload_bytes",
    "largest_unsigned_payload_bytes",
    "read_envelope",
]

_UUID = "0" * 36
# The longest a ``Timestamp`` is: seconds with nine fractional digits.
_TIMESTAMP = "2026-01-01T00:00:00.123456789Z"
# The longest key id (``trust.keys.KEY_ID_PATTERN``).
_KEY_ID = "k" * 128


def _largest_payload_bytes(predicate_type: str, predicate: dict[str, object]) -> int:
    """The size of the payload of a statement of ``predicate_type`` with ``predicate`` that lists
    ``MAX_AUDIT_PACKAGE_FILES`` files, each at the longest path and the largest size: the canonical JSON of one file,
    once per file, joined by commas, in a statement whose list of files is empty."""
    file = canonical_bytes(
        {
            "annotations": {"size": MAX_AUDIT_PACKAGE_UNPACKED_BYTES},
            "digest": {"sha256": "0" * 64},
            "name": "a" * MAX_AUDIT_PACKAGE_PATH_BYTES,
        }
    )
    empty = canonical_bytes(
        {"_type": STATEMENT_TYPE, "subject": [], "predicateType": predicate_type, "predicate": predicate}
    )
    return len(empty) + MAX_AUDIT_PACKAGE_FILES * len(file) + MAX_AUDIT_PACKAGE_FILES - 1


def _largest_period() -> dict[str, object]:
    """The largest predicate fields every audit package has."""
    return {
        "package_id": _UUID,
        "server": "s" * MAX_SERVER_NAME_LENGTH,
        "organization_id": _UUID,
        "period_start": _TIMESTAMP,
        "period_end": _TIMESTAMP,
        "issued_at": _TIMESTAMP,
    }


def largest_payload_bytes() -> int:
    """The size of the payload of a signed statement that lists ``MAX_AUDIT_PACKAGE_FILES`` files, each at the longest
    path and the largest size, with the largest predicate."""
    replaces = {
        "digest": "sha256:" + "0" * 64,
        "key_id": _KEY_ID,
        "reason": max(get_args(AuditPackageReissueReason), key=len),
    }
    return _largest_payload_bytes(AUDIT_PACKAGE_PREDICATE_TYPE, {**_largest_period(), "replaces": replaces})


def largest_unsigned_payload_bytes() -> int:
    """The size of the payload of an unsigned statement that lists ``MAX_AUDIT_PACKAGE_FILES`` files, each at the
    longest path and the largest size, with the largest predicate, which has no ``replaces``."""
    return _largest_payload_bytes(UNSIGNED_AUDIT_PACKAGE_PREDICATE_TYPE, _largest_period())


# The largest audit package statement a reader reads: the envelope of the largest payload a statement can have.
MAX_AUDIT_PACKAGE_STATEMENT_BYTES: Final = envelope_size(largest_payload_bytes())
# The largest payload whose envelope a reader reads: its base64 and the envelope around it fit
# ``MAX_AUDIT_PACKAGE_STATEMENT_BYTES``.
MAX_AUDIT_PACKAGE_PAYLOAD_BYTES: Final = max_payload_bytes(MAX_AUDIT_PACKAGE_STATEMENT_BYTES)
# The largest payload of an unsigned statement a reader reads: the statement itself, with no envelope around it.
MAX_UNSIGNED_AUDIT_PACKAGE_PAYLOAD_BYTES: Final = largest_unsigned_payload_bytes()
# How each refusal names an audit package statement.
_WHAT: Final = "an audit package statement"


@contextmanager
def _refused_as_audit_package() -> Iterator[None]:
    """Raise an envelope's refusal as an ``AuditPackageError`` with the same reason and message."""
    try:
        yield
    except EnvelopeError as error:
        raise AuditPackageError(error.reason, str(error)) from None


def read_envelope(data: bytes) -> Envelope:
    """The envelope in ``data``, read strictly; raises ``AuditPackageError`` naming why it is refused.

    The signature is read but not verified.
    """
    with _refused_as_audit_package():
        return signed_envelope.read_envelope(data, what=_WHAT, max_bytes=MAX_AUDIT_PACKAGE_STATEMENT_BYTES)


def check_payload_size(payload: bytes) -> None:
    """Raise ``AuditPackageError`` (``too_large``) when ``payload`` is longer than ``MAX_AUDIT_PACKAGE_PAYLOAD_BYTES``,
    so a signer never writes a statement a reader refuses."""
    with _refused_as_audit_package():
        signed_envelope.check_payload_size(payload, what=_WHAT, limit=MAX_AUDIT_PACKAGE_PAYLOAD_BYTES)


def envelope(payload: bytes, *, key_id: str, signature: bytes) -> bytes:
    """The envelope of ``payload`` signed by ``key_id`` with the raw 64-byte ``r‖s`` ``signature``, as canonical JSON
    (RFC 8785), the signature in DER form. Raises ``AuditPackageError`` (``too_large``) when a reader would refuse it
    for its size, and ``signature.SignatureError`` for a signature not in its low-S form
    (``signature.normalized_signature`` gives it)."""
    with _refused_as_audit_package():
        return signed_envelope.envelope(
            payload, what=_WHAT, key_id=key_id, signature=signature, max_bytes=MAX_AUDIT_PACKAGE_STATEMENT_BYTES
        )
