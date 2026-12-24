"""The envelope a run list is signed in: the contract's Dead Simple Signing Envelope (DSSE,
``iltero_schemas.signing.envelope``), read and written with the run list's size cap and refused with ``RunListError``.

A reader reads at most ``MAX_RUN_LIST_STATEMENT_BYTES``, and a signer writes no larger envelope
(``check_payload_size``). The cap is not chosen by hand: it is the size of the envelope of a run list that names
``MAX_LISTED_RUNS`` runs, each as long as a run can be written and each with a run statement.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Final, get_args

from iltero_schemas.canonical.common.encoding import INT_MAX, canonical_bytes
from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.models.common.in_toto import STATEMENT_TYPE
from iltero_schemas.models.common.run_end import RunEndingReason
from iltero_schemas.models.common.run_list import (
    MAX_LISTED_RUNS,
    RUN_LIST_PREDICATE_TYPE,
    NoStatementReason,
    RunListReissueReason,
)
from iltero_schemas.run_list.reasons import RunListError
from iltero_schemas.signing import envelope as signed_envelope
from iltero_schemas.signing.envelope import Envelope, EnvelopeError, envelope_size, max_payload_bytes
from iltero_schemas.trust.keys import MAX_SERVER_NAME_LENGTH

__all__ = [
    "Envelope",
    "MAX_RUN_LIST_PAYLOAD_BYTES",
    "MAX_RUN_LIST_STATEMENT_BYTES",
    "check_payload_size",
    "envelope",
    "largest_payload_bytes",
    "read_envelope",
]

_UUID = "0" * 36
_DIGEST = "sha256:" + "0" * 64
# The longest a ``Timestamp`` is: seconds with nine fractional digits.
_TIMESTAMP = "2026-01-01T00:00:00.123456789Z"
_MONTH = "2026-01-01T00:00:00Z"
# The longest key id (``trust.keys.KEY_ID_PATTERN``) and the longest environment key
# (``fields.ENVIRONMENT_KEY_PATTERN``).
_KEY_ID = "k" * 128
_ENVIRONMENT_KEY = "e" * 50


def largest_payload_bytes() -> int:
    """The size of the payload of a run list that names ``MAX_LISTED_RUNS`` runs, each as long as a run is written and
    each with a run statement, with the largest predicate: the canonical JSON of one run, and of one subject, once per
    run, joined by commas, in a statement whose list of runs and list of subjects are empty."""
    run = canonical_bytes(
        {
            "run_id": _UUID,
            "activity": max(ACTIVITIES, key=len),
            "environment": _ENVIRONMENT_KEY,
            "production": False,
            "opened_at": _TIMESTAMP,
            "end": {
                "ended_at": _TIMESTAMP,
                "ending": "abandoned",
                "ending_reason": max(get_args(RunEndingReason), key=len),
                "statement_content_digest": _DIGEST,
                "no_statement_reason": max(get_args(NoStatementReason), key=len),
            },
        }
    )
    subject = canonical_bytes({"name": _UUID, "digest": {"sha256": "0" * 64}})
    empty = canonical_bytes(
        {
            "_type": STATEMENT_TYPE,
            "subject": [],
            "predicateType": RUN_LIST_PREDICATE_TYPE,
            "predicate": {
                "server": "s" * MAX_SERVER_NAME_LENGTH,
                "organization_id": _UUID,
                "first_period_start": _MONTH,
                "period_start": _MONTH,
                "period_end": _MONTH,
                "statements_read_at": _TIMESTAMP,
                "issued_at": _TIMESTAMP,
                "previous": {"period_start": _MONTH, "content_digest": _DIGEST},
                "ledger_head": {"sequence": INT_MAX, "keyed_hash": "0" * 64},
                "listing": "too_many_runs_to_list",
                "run_count": INT_MAX,
                "runs": [],
                "replaces": {
                    "digest": _DIGEST,
                    "key_id": _KEY_ID,
                    "reason": max(get_args(RunListReissueReason), key=len),
                },
            },
        }
    )
    return len(empty) + MAX_LISTED_RUNS * (len(run) + len(subject) + 2) - 2


# The largest run list a reader reads: the envelope of the largest payload a run list can have.
MAX_RUN_LIST_STATEMENT_BYTES: Final = envelope_size(largest_payload_bytes())
# The largest payload whose envelope a reader reads: its base64 and the envelope around it fit
# ``MAX_RUN_LIST_STATEMENT_BYTES``.
MAX_RUN_LIST_PAYLOAD_BYTES: Final = max_payload_bytes(MAX_RUN_LIST_STATEMENT_BYTES)
# How each refusal names a run list.
_WHAT: Final = "a run list"


@contextmanager
def _refused_as_run_list() -> Iterator[None]:
    """Raise an envelope's refusal as a ``RunListError`` with the same reason and message."""
    try:
        yield
    except EnvelopeError as error:
        raise RunListError(error.reason, str(error)) from None


def read_envelope(data: bytes) -> Envelope:
    """The envelope in ``data``, read strictly; raises ``RunListError`` naming why it is refused.

    The signature is read but not verified.
    """
    with _refused_as_run_list():
        return signed_envelope.read_envelope(data, what=_WHAT, max_bytes=MAX_RUN_LIST_STATEMENT_BYTES)


def check_payload_size(payload: bytes) -> None:
    """Raise ``RunListError`` (``too_large``) when ``payload`` is longer than ``MAX_RUN_LIST_PAYLOAD_BYTES``, so a
    signer never writes a run list a reader refuses."""
    with _refused_as_run_list():
        signed_envelope.check_payload_size(payload, what=_WHAT, limit=MAX_RUN_LIST_PAYLOAD_BYTES)


def envelope(payload: bytes, *, key_id: str, signature: bytes) -> bytes:
    """The envelope of ``payload`` signed by ``key_id`` with the raw 64-byte ``r‖s`` ``signature``, as canonical JSON
    (RFC 8785), the signature in DER form. Raises ``RunListError`` (``too_large``) when a reader would refuse it for
    its size, and ``signature.SignatureError`` for a signature not in its low-S form
    (``signature.normalized_signature`` gives it)."""
    with _refused_as_run_list():
        return signed_envelope.envelope(
            payload, what=_WHAT, key_id=key_id, signature=signature, max_bytes=MAX_RUN_LIST_STATEMENT_BYTES
        )
