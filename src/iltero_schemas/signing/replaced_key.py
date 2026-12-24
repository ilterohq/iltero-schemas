"""The check of the key of the statement a re-issue replaces, which a run statement, an audit package and a run list
share: the replaced key is another key of the trust set, of the purpose the statement is checked for, of the same
server, revoked, neither retired nor revoked before the replaced statement could have been signed, and revoked no later
than the re-issue. Each kind of statement words its refusals (``ReplacedKeySentences``) and names the code of the one
rule that differs, the time the replaced key must have reached (``retired_code``)."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from iltero_schemas.models.common.fields import nanoseconds_between
from iltero_schemas.signing.envelope import EnvelopeError
from iltero_schemas.trust import KeyNotHeldError, KeyOfAnotherPurposeError, KeyPurpose, SigningKey, key_of_purpose

__all__ = [
    "REISSUED_BEFORE_THE_REVOCATION",
    "REISSUED_BY_THE_REPLACED_KEY",
    "REPLACED_KEY_NOT_REVOKED",
    "REPLACED_KEY_NOT_TRUSTED",
    "REPLACED_KEY_OF_ANOTHER_PURPOSE",
    "REPLACED_KEY_OF_ANOTHER_SERVER",
    "ReplacedKeySentences",
    "check_replaced_key",
]

# The codes every kind of re-issued statement refuses with.
REISSUED_BY_THE_REPLACED_KEY: Final = "reissued_by_the_replaced_key"
REPLACED_KEY_NOT_TRUSTED: Final = "replaced_key_not_trusted"
REPLACED_KEY_OF_ANOTHER_PURPOSE: Final = "replaced_key_of_another_purpose"
REPLACED_KEY_OF_ANOTHER_SERVER: Final = "replaced_key_of_another_server"
REPLACED_KEY_NOT_REVOKED: Final = "replaced_key_not_revoked"
REISSUED_BEFORE_THE_REVOCATION: Final = "reissued_before_the_revocation"


@dataclass(frozen=True)
class ReplacedKeySentences:
    """The sentence of each refusal, for one kind of statement."""

    signed_with_the_replaced_key: str
    not_trusted: str
    of_another_purpose: str
    of_another_server: str
    not_revoked: str
    retired_too_early: str
    reissued_before_the_revocation: str


def check_replaced_key(
    *,
    replaced_key_id: str,
    key: SigningKey,
    keys: Mapping[str, SigningKey],
    purpose: KeyPurpose,
    must_have_signed_until: str,
    issued_at: str,
    retired_code: str,
    sentences: ReplacedKeySentences,
    error: type[EnvelopeError],
) -> None:
    """Raise ``error`` unless the key ``replaced_key_id`` of the statement a re-issue signed with ``key`` at
    ``issued_at`` replaces holds against the trust set ``keys`` for ``purpose``. The replaced key signed the replaced
    statement, so it was neither retired nor revoked before ``must_have_signed_until``, refused with ``retired_code``.
    The replaced key's revocation time is always checked: a replaced key that names none is refused."""
    if replaced_key_id == key.key_id:
        raise error(REISSUED_BY_THE_REPLACED_KEY, sentences.signed_with_the_replaced_key)
    try:
        replaced = key_of_purpose(keys, replaced_key_id, purpose)
    except KeyNotHeldError:
        raise error(REPLACED_KEY_NOT_TRUSTED, sentences.not_trusted) from None
    except KeyOfAnotherPurposeError:
        raise error(REPLACED_KEY_OF_ANOTHER_PURPOSE, sentences.of_another_purpose) from None
    if replaced.server != key.server:
        raise error(REPLACED_KEY_OF_ANOTHER_SERVER, sentences.of_another_server)
    if replaced.status != "revoked":
        raise error(REPLACED_KEY_NOT_REVOKED, sentences.not_revoked)
    signing_ended_at = replaced.retired_at or replaced.revoked_at
    if signing_ended_at is not None and nanoseconds_between(must_have_signed_until, signing_ended_at) < 0:
        raise error(retired_code, sentences.retired_too_early)
    if replaced.revoked_at is None or nanoseconds_between(replaced.revoked_at, issued_at) < 0:
        raise error(REISSUED_BEFORE_THE_REVOCATION, sentences.reissued_before_the_revocation)
