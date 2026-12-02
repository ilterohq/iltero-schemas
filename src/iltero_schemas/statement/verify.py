"""Verifying a run statement: its envelope, its key, its signature and its payload.

``verify_run_statement`` reads the envelope strictly, takes the key its signature names from the trust set, for the
``run_statement`` purpose only, refuses a revoked key (a retired key still verifies what it signed), verifies the
signature with the reader's ``SignatureCheck``, and only then reads the payload: a run statement, read strictly, whose
bytes are exactly its canonical JSON (RFC 8785), so no two readers read different content, naming as the server that
opened the run the server the key belongs to, and a run that ended while the key was valid: no earlier than its status
began and, for a retired key, no later than it was retired (a signature carries no trusted time, so this is a check of
consistency only).

A re-issued statement (one that names the statement it ``replaces``) is checked against the time the server says it
re-issued it, ``reissued_at``, in place of the run's end: no earlier than the run ended, and while its key was valid. It
is accepted only when the key of the statement it replaces is another key of the trust set, of the run statement
purpose and of the same server, neither retired nor revoked before the run ended, and revoked no later than the
re-issue. A later key may then sign for an earlier run. Whether a re-issue holds what the statement it replaces held is
``reissue.reissue_differences``; whether the statement is the one of a given record is ``differences.compare_record``.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Generic, TypeVar, cast

from pydantic import ValidationError

from iltero_schemas.canonical.common.encoding import digest
from iltero_schemas.models.common.fields import nanoseconds_between
from iltero_schemas.models.common.run_statement import RunStatement, RunStatementReplacement
from iltero_schemas.models.common.strict_json import strict_json
from iltero_schemas.statement.envelope import dsse_signing_input, read_envelope
from iltero_schemas.statement.payload import statement_payload
from iltero_schemas.statement.reasons import (
    ISSUED_BEFORE_THE_RUN_ENDED,
    KEY_NOT_TRUSTED,
    KEY_NOT_VALID_AT_THE_REISSUE,
    KEY_NOT_VALID_AT_THE_RUN_END,
    KEY_OF_ANOTHER_PURPOSE,
    KEY_OF_ANOTHER_SERVER,
    KEY_REVOKED,
    PAYLOAD_NOT_A_RUN_STATEMENT,
    PAYLOAD_NOT_CANONICAL,
    REISSUED_BEFORE_THE_REVOCATION,
    REISSUED_BY_THE_REPLACED_KEY,
    REPLACED_KEY_NOT_REVOKED,
    REPLACED_KEY_NOT_TRUSTED,
    REPLACED_KEY_OF_ANOTHER_PURPOSE,
    REPLACED_KEY_OF_ANOTHER_SERVER,
    REPLACED_KEY_RETIRED_BEFORE_THE_RUN_ENDED,
    SIGNATURE_INVALID,
    RunStatementError,
)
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
class VerifiedRunStatement(Generic[Key]):
    """A run statement whose signature verified: the statement, its payload bytes, its digest (the sha256 digest of
    the payload), and the key of the trust set that signed it."""

    statement: RunStatement
    payload: bytes
    digest: str
    key: Key


def read_run_statement(payload: bytes) -> RunStatement:
    """The run statement ``payload`` holds, which must be exactly its canonical JSON; raises ``RunStatementError``
    otherwise. It verifies nothing: a statement is relied on only through ``verify_run_statement``."""
    try:
        statement = RunStatement.model_validate(strict_json(payload, "a run statement's payload"))
        canonical = statement_payload(statement)
    except (ValueError, ValidationError, UnicodeError, RecursionError):
        # Whatever fails while reading the payload, such as a lone surrogate with no canonical form, refuses it.
        raise RunStatementError(
            PAYLOAD_NOT_A_RUN_STATEMENT, "the envelope's payload is not a run statement this contract reads"
        ) from None
    if canonical != payload:
        raise RunStatementError(
            PAYLOAD_NOT_CANONICAL, "the envelope's payload is not the canonical JSON (RFC 8785) of its statement"
        )
    return statement


def verify_run_statement(
    data: bytes, keys: Mapping[str, Key], signature_check: SignatureCheck
) -> VerifiedRunStatement[Key]:
    """The run statement in the envelope ``data``, verified against the trust set ``keys`` (``SIGNING_KEYS``, or
    ``trust.trusted_keys`` with an operator's file) with ``signature_check``.

    Raises ``RunStatementError`` with the reason code of the first rule that fails.
    """
    envelope = read_envelope(data)
    try:
        key = cast(Key, key_of_purpose(keys, envelope.key_id, "run_statement"))
    except KeyNotHeldError:
        raise RunStatementError(KEY_NOT_TRUSTED, "the run statement's key is not one the trust set holds") from None
    except KeyOfAnotherPurposeError:
        raise RunStatementError(
            KEY_OF_ANOTHER_PURPOSE, "the run statement's key is trusted for another purpose than run statements"
        ) from None
    if not key.can_verify:
        raise RunStatementError(
            KEY_REVOKED,
            "the run statement's key is revoked, so nothing it signed is trusted; a re-issued statement may exist for "
            "this run",
        )
    if not signature_check(key.public_key_der, dsse_signing_input(envelope.payload), envelope.signature):
        raise RunStatementError(SIGNATURE_INVALID, "the run statement's signature does not verify with its key")
    statement = read_run_statement(envelope.payload)
    run = statement.predicate.run
    if run.server != key.server:
        raise RunStatementError(
            KEY_OF_ANOTHER_SERVER, "the run statement's key belongs to another server than the one that opened the run"
        )
    # The model reads both or neither of what a statement replaces and when it was re-issued.
    replaces, reissued_at = statement.predicate.replaces, statement.predicate.reissued_at
    if replaces is None or reissued_at is None:
        if not key_valid_at(key, run.ended_at):
            raise RunStatementError(
                KEY_NOT_VALID_AT_THE_RUN_END,
                "the run statement says the run ended before its key's status began or after its key was retired",
            )
    else:
        _check_reissue(replaces, reissued_at, run.ended_at, key, keys)
    return VerifiedRunStatement(statement, envelope.payload, digest(envelope.payload), key)


def _check_reissue(
    replaces: RunStatementReplacement,
    reissued_at: str,
    ended_at: str,
    key: SigningKey,
    keys: Mapping[str, SigningKey],
) -> None:
    """Raise ``RunStatementError`` unless a statement of a run that ended at ``ended_at``, re-issued at ``reissued_at``
    with ``key`` to replace ``replaces``, holds against the trust set ``keys`` (see the module's description). The
    replaced key's revocation time is always checked: a replaced key that names none is refused."""
    if nanoseconds_between(ended_at, reissued_at) < 0:
        raise RunStatementError(
            ISSUED_BEFORE_THE_RUN_ENDED, "the re-issued run statement says it was issued before its run ended"
        )
    if not key_valid_at(key, reissued_at):
        raise RunStatementError(
            KEY_NOT_VALID_AT_THE_REISSUE,
            "the re-issued run statement says it was issued before its key's status began or after its key was retired",
        )
    if replaces.key_id == key.key_id:
        raise RunStatementError(
            REISSUED_BY_THE_REPLACED_KEY,
            "the re-issued run statement is signed with the key of the statement it replaces",
        )
    try:
        replaced = key_of_purpose(keys, replaces.key_id, "run_statement")
    except KeyNotHeldError:
        raise RunStatementError(
            REPLACED_KEY_NOT_TRUSTED, "the key of the run statement it replaces is not one the trust set holds"
        ) from None
    except KeyOfAnotherPurposeError:
        raise RunStatementError(
            REPLACED_KEY_OF_ANOTHER_PURPOSE,
            "the key of the run statement it replaces is trusted for another purpose than run statements",
        ) from None
    if replaced.server != key.server:
        raise RunStatementError(
            REPLACED_KEY_OF_ANOTHER_SERVER, "the key of the run statement it replaces belongs to another server"
        )
    if replaced.status != "revoked":
        raise RunStatementError(
            REPLACED_KEY_NOT_REVOKED,
            "the key of the run statement it replaces is not revoked, so that statement still stands",
        )
    # The replaced key signed when the run ended, so it was neither retired nor revoked before then.
    signing_ended_at = replaced.retired_at or replaced.revoked_at
    if signing_ended_at is not None and nanoseconds_between(ended_at, signing_ended_at) < 0:
        raise RunStatementError(
            REPLACED_KEY_RETIRED_BEFORE_THE_RUN_ENDED,
            "the key of the run statement it replaces was retired or revoked before the run ended",
        )
    if replaced.revoked_at is None or nanoseconds_between(replaced.revoked_at, reissued_at) < 0:
        raise RunStatementError(
            REISSUED_BEFORE_THE_REVOCATION,
            "the re-issued run statement says it was issued before the key it replaces was revoked",
        )
