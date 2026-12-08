"""The envelope a run statement is signed in: the contract's Dead Simple Signing Envelope (DSSE, ``iltero_schemas
.envelope``), read and written with the run statement's size cap and refused with ``RunStatementError``.

A reader reads at most ``MAX_RUN_STATEMENT_BYTES``, and a signer writes no larger envelope (``check_payload_size``).
Beside a record package a statement is kept as ``RUN_STATEMENT_FILE_NAME``; a server may add, beside it, a timestamp
of the statement as ``RUN_STATEMENT_TIMESTAMP_FILE_NAME``, which this version does not read.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Final

from iltero_schemas.signing import envelope as signed_envelope
from iltero_schemas.signing.envelope import (
    PAYLOAD_TYPE,
    Envelope,
    EnvelopeError,
    der_signature,
    dsse_signing_input,
    max_payload_bytes,
    raw_signature,
)
from iltero_schemas.statement.reasons import RunStatementError

__all__ = [
    "MAX_RUN_STATEMENT_BYTES",
    "MAX_RUN_STATEMENT_PAYLOAD_BYTES",
    "PAYLOAD_TYPE",
    "RUN_STATEMENT_FILE_NAME",
    "RUN_STATEMENT_TIMESTAMP_FILE_NAME",
    "Envelope",
    "check_payload_size",
    "der_signature",
    "dsse_signing_input",
    "envelope",
    "raw_signature",
    "read_envelope",
]

# The name of the file a run statement is kept under beside a record package, never inside it.
RUN_STATEMENT_FILE_NAME: Final = "run-statement.json"
# The name of the file a server may add beside a run statement: an RFC 3161 timestamp response whose message imprint is
# the SHA-256 digest of the decoded bytes of the envelope's single signature (``sig`` after base64 decoding, the DER
# signature). This version reads no such file.
RUN_STATEMENT_TIMESTAMP_FILE_NAME: Final = "run-statement.tsr"
# The largest run statement a reader reads. A signer refuses to write a larger one (``check_payload_size``).
MAX_RUN_STATEMENT_BYTES: Final = 16 * 1024 * 1024
# The largest payload whose envelope a reader reads: its base64 and the envelope around it fit
# ``MAX_RUN_STATEMENT_BYTES``.
MAX_RUN_STATEMENT_PAYLOAD_BYTES: Final = max_payload_bytes(MAX_RUN_STATEMENT_BYTES)
# How each refusal names a run statement.
_WHAT: Final = "a run statement"


@contextmanager
def _refused_as_run_statement() -> Iterator[None]:
    """Raise an envelope's refusal as a ``RunStatementError`` with the same reason and message."""
    try:
        yield
    except EnvelopeError as error:
        raise RunStatementError(error.reason, str(error)) from None


def read_envelope(data: bytes) -> Envelope:
    """The envelope in ``data``, read strictly; raises ``RunStatementError`` naming why it is refused.

    The signature is read but not verified: ``verify.verify_run_statement`` does that.
    """
    with _refused_as_run_statement():
        return signed_envelope.read_envelope(data, what=_WHAT, max_bytes=MAX_RUN_STATEMENT_BYTES)


def check_payload_size(payload: bytes) -> None:
    """Raise ``RunStatementError`` (``too_large``) when ``payload`` is longer than ``MAX_RUN_STATEMENT_PAYLOAD_BYTES``,
    so a signer never writes a statement a reader refuses."""
    with _refused_as_run_statement():
        signed_envelope.check_payload_size(payload, what=_WHAT, limit=MAX_RUN_STATEMENT_PAYLOAD_BYTES)


def envelope(payload: bytes, *, key_id: str, signature: bytes) -> bytes:
    """The envelope of ``payload`` signed by ``key_id`` with the raw 64-byte ``r‖s`` ``signature``, as canonical JSON
    (RFC 8785), the signature in DER form. Raises ``RunStatementError`` (``too_large``) when a reader would refuse it
    for its size, and ``signature.SignatureError`` for a signature not in its low-S form
    (``signature.normalized_signature`` gives it)."""
    with _refused_as_run_statement():
        return signed_envelope.envelope(
            payload, what=_WHAT, key_id=key_id, signature=signature, max_bytes=MAX_RUN_STATEMENT_BYTES
        )
