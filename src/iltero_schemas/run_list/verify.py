"""Verifying a run list: its envelope, its key, its signature and its payload.

``verify_run_list`` reads the envelope strictly, takes the key its signature names from the trust set, for the
``run_list`` purpose only, refuses a revoked key (a retired key still verifies what it signed), verifies the signature
with the reader's ``SignatureCheck``, and only then reads the payload: a run list, read strictly, whose bytes are
exactly its canonical JSON (RFC 8785). The server the run list names must be the server the key belongs to, and the run
list must say it was issued while the key was valid: no earlier than its status began and, for a retired key, no later
than it was retired (a signature carries no trusted time, so this is a check of consistency only).

A run list re-issued because its key was revoked (``replaces.reason`` is ``signing_key_revoked``) is accepted only when
the key it replaces passes ``replaced_key.check_replaced_key``.

``read_run_list_for_comparison`` reads a run list whose key is revoked, for one purpose: to compare it with the run list
that replaces it (``reissue``, ``chain``). It checks the signature and the key's purpose and server, never that the key
is still trusted. What it returns is never relied on.

It checks nothing of the organization and the month the run list names: the caller checks that they are the ones it
asked for.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final, Generic, TypeVar, cast

from iltero_schemas.canonical.common.encoding import digest
from iltero_schemas.models.common.run_list import RunListReplacement, RunListStatement
from iltero_schemas.run_list.envelope import read_envelope
from iltero_schemas.run_list.payload import read_run_list_statement
from iltero_schemas.run_list.reasons import (
    KEY_NOT_TRUSTED,
    KEY_NOT_VALID_AT_THE_ISSUE,
    KEY_OF_ANOTHER_PURPOSE,
    KEY_OF_ANOTHER_SERVER,
    KEY_REVOKED,
    REPLACED_KEY_RETIRED_BEFORE_THE_PERIOD_ENDED,
    SIGNATURE_INVALID,
    RunListError,
)
from iltero_schemas.signing.envelope import Envelope, dsse_signing_input
from iltero_schemas.signing.replaced_key import ReplacedKeySentences, check_replaced_key
from iltero_schemas.trust import (
    KeyNotHeldError,
    KeyOfAnotherPurposeError,
    SignatureCheck,
    SigningKey,
    key_of_purpose,
    key_valid_at,
)

__all__ = ["ComparedRunList", "Key", "VerifiedRunList", "read_run_list_for_comparison", "verify_run_list"]

Key = TypeVar("Key", bound=SigningKey)


@dataclass(frozen=True)
class VerifiedRunList(Generic[Key]):
    """A run list whose signature verified: the run list, its payload bytes, its digest (the sha256 digest of the
    payload), and the key of the trust set that signed it."""

    statement: RunListStatement
    payload: bytes
    digest: str
    key: Key


@dataclass(frozen=True)
class ComparedRunList(Generic[Key]):
    """A run list signed with a key that may be revoked, read only to be compared with its re-issue: the run list, its
    payload bytes, its digest, and the key that signed it. It is never trusted."""

    statement: RunListStatement
    payload: bytes
    digest: str
    key: Key


def _signing_key(envelope: Envelope, keys: Mapping[str, Key]) -> Key:
    """The key of the run list purpose ``envelope`` names, from the trust set ``keys``."""
    try:
        return cast(Key, key_of_purpose(keys, envelope.key_id, "run_list"))
    except KeyNotHeldError:
        raise RunListError(KEY_NOT_TRUSTED, "the run list's key is not one the trust set holds") from None
    except KeyOfAnotherPurposeError:
        raise RunListError(
            KEY_OF_ANOTHER_PURPOSE, "the run list's key is trusted for another purpose than run lists"
        ) from None


def _signed_statement(envelope: Envelope, key: SigningKey, signature_check: SignatureCheck) -> RunListStatement:
    """The run list in ``envelope`` once its signature verifies with ``key`` and its server is the key's."""
    if not signature_check(key.public_key_der, dsse_signing_input(envelope.payload), envelope.signature):
        raise RunListError(SIGNATURE_INVALID, "the run list's signature does not verify with its key")
    statement = read_run_list_statement(envelope.payload)
    if statement.predicate.server != key.server:
        raise RunListError(
            KEY_OF_ANOTHER_SERVER, "the run list's key belongs to another server than the one that built it"
        )
    return statement


def verify_run_list(data: bytes, keys: Mapping[str, Key], signature_check: SignatureCheck) -> VerifiedRunList[Key]:
    """The run list in the envelope ``data``, verified against the trust set ``keys`` (``SIGNING_KEYS``, or
    ``trust.trusted_keys`` with an operator's file) with ``signature_check``.

    Raises ``RunListError`` with the reason code of the first rule that fails.
    """
    envelope = read_envelope(data)
    key = _signing_key(envelope, keys)
    if not key.can_verify:
        raise RunListError(
            KEY_REVOKED,
            "the run list's key is revoked, so nothing it signed is trusted; a re-issued run list may exist for "
            "this month",
        )
    statement = _signed_statement(envelope, key, signature_check)
    predicate = statement.predicate
    if not key_valid_at(key, predicate.issued_at):
        raise RunListError(
            KEY_NOT_VALID_AT_THE_ISSUE,
            "the run list says it was issued before its key's status began or after its key was retired",
        )
    if predicate.replaces is not None:
        _check_replaced_key(predicate.replaces, predicate.period_end, predicate.issued_at, key, keys)
    return VerifiedRunList(statement, envelope.payload, digest(envelope.payload), key)


def read_run_list_for_comparison(
    data: bytes, keys: Mapping[str, Key], signature_check: SignatureCheck
) -> ComparedRunList[Key]:
    """The run list in the envelope ``data``, signed with a key of the run list purpose of the trust set ``keys``,
    whatever that key's status, to be compared with the run list that replaces it. The result is never trusted: it is
    used only to compare.

    Raises ``RunListError`` with the reason code of the first rule that fails; a revoked key is not one.
    """
    envelope = read_envelope(data)
    key = _signing_key(envelope, keys)
    statement = _signed_statement(envelope, key, signature_check)
    return ComparedRunList(statement, envelope.payload, digest(envelope.payload), key)


_SENTENCES: Final = ReplacedKeySentences(
    signed_with_the_replaced_key="the re-issued run list is signed with the key of the run list it replaces",
    not_trusted="the key of the run list it replaces is not one the trust set holds",
    of_another_purpose="the key of the run list it replaces is trusted for another purpose than run lists",
    of_another_server="the key of the run list it replaces belongs to another server",
    not_revoked="the key of the run list it replaces is not revoked, so that run list still stands",
    retired_too_early="the key of the run list it replaces was retired or revoked before the run list's period ended",
    reissued_before_the_revocation="the re-issued run list says it was issued before the key it replaces was revoked",
)


def _check_replaced_key(
    replaces: RunListReplacement, period_end: str, issued_at: str, key: SigningKey, keys: Mapping[str, SigningKey]
) -> None:
    """Raise ``RunListError`` unless a run list of a period that ended at ``period_end``, issued at ``issued_at`` with
    ``key`` to replace ``replaces`` for a revoked key holds against the trust set ``keys`` (see the module's
    description). The replaced run list was issued after the period ended, so its key was neither retired nor revoked
    before then."""
    check_replaced_key(
        replaced_key_id=replaces.key_id,
        key=key,
        keys=keys,
        purpose="run_list",
        must_have_signed_until=period_end,
        issued_at=issued_at,
        retired_code=REPLACED_KEY_RETIRED_BEFORE_THE_PERIOD_ENDED,
        sentences=_SENTENCES,
        error=RunListError,
    )
