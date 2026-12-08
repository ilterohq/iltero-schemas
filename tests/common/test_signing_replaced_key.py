"""The key of the statement a re-issue replaces holds only when it is another, revoked key of the same server and
purpose that signed in time, and each refusal is the sentence and code its caller gives."""

from __future__ import annotations

import dataclasses

import pytest

from iltero_schemas.signing.envelope import EnvelopeError
from iltero_schemas.signing.replaced_key import (
    REISSUED_BEFORE_THE_REVOCATION,
    REISSUED_BY_THE_REPLACED_KEY,
    REPLACED_KEY_NOT_REVOKED,
    REPLACED_KEY_NOT_TRUSTED,
    REPLACED_KEY_OF_ANOTHER_PURPOSE,
    REPLACED_KEY_OF_ANOTHER_SERVER,
    ReplacedKeySentences,
    check_replaced_key,
)
from iltero_schemas.statement import reasons
from iltero_schemas.trust import SigningKey
from tests.statements import Signer

RETIRED_TOO_EARLY = "retired_too_early_code"
SENTENCES = ReplacedKeySentences(
    signed_with_the_replaced_key="signed with the replaced key",
    not_trusted="not trusted",
    of_another_purpose="of another purpose",
    of_another_server="of another server",
    not_revoked="not revoked",
    retired_too_early="retired too early",
    reissued_before_the_revocation="before the revocation",
)
OLD, NEW = Signer(), Signer()
REVOKED = dataclasses.replace(
    OLD.key(key_id="old", purpose="run_list"),
    status="revoked",
    retired_at="2026-11-26T00:00:00Z",
    revoked_at="2026-11-27T00:00:00Z",
    revocation_reason="key_compromised",
)
SUCCESSOR = dataclasses.replace(NEW.key(key_id="new", purpose="run_list"), valid_from="2026-11-26T00:00:00Z")
KEYS: dict[str, SigningKey] = {"old": REVOKED, "new": SUCCESSOR}
SIGNED_UNTIL = "2026-11-01T00:00:00Z"
ISSUED_AT = "2026-11-27T12:00:00Z"


class SomeError(EnvelopeError):
    """The refusal of a test."""


def _check(
    keys: dict[str, SigningKey] | None = None,
    replaced: str = "old",
    until: str = SIGNED_UNTIL,
    issued_at: str = ISSUED_AT,
) -> None:
    check_replaced_key(
        replaced_key_id=replaced,
        key=SUCCESSOR,
        keys=KEYS if keys is None else keys,
        purpose="run_list",
        must_have_signed_until=until,
        issued_at=issued_at,
        retired_code=RETIRED_TOO_EARLY,
        sentences=SENTENCES,
        error=SomeError,
    )


def _refusal(**given: object) -> tuple[str, str]:
    with pytest.raises(SomeError) as refused:
        _check(**given)  # type: ignore[arg-type]
    return refused.value.reason, str(refused.value)


def test_a_revoked_key_of_the_same_server_and_purpose_that_signed_in_time_holds() -> None:
    _check()


def test_the_key_that_signs_the_reissue_cannot_be_the_one_it_replaces() -> None:
    assert _refusal(replaced="new") == (REISSUED_BY_THE_REPLACED_KEY, "signed with the replaced key")


def test_a_replaced_key_the_trust_set_does_not_hold_is_refused() -> None:
    assert _refusal(replaced="other") == (REPLACED_KEY_NOT_TRUSTED, "not trusted")


def test_a_replaced_key_of_another_purpose_is_refused() -> None:
    keys = {**KEYS, "old": dataclasses.replace(REVOKED, purpose="run_statement")}
    assert _refusal(keys=keys) == (REPLACED_KEY_OF_ANOTHER_PURPOSE, "of another purpose")


def test_a_replaced_key_of_another_server_is_refused() -> None:
    keys = {**KEYS, "old": dataclasses.replace(REVOKED, server="iltero.operator.example")}
    assert _refusal(keys=keys) == (REPLACED_KEY_OF_ANOTHER_SERVER, "of another server")


def test_a_replaced_key_that_is_not_revoked_is_refused() -> None:
    keys = {**KEYS, "old": dataclasses.replace(REVOKED, status="retired", revoked_at=None, revocation_reason=None)}
    assert _refusal(keys=keys) == (REPLACED_KEY_NOT_REVOKED, "not revoked")


def test_a_replaced_key_retired_before_the_statement_it_replaces_could_be_signed_is_refused_with_the_callers_code() -> (
    None
):
    assert _refusal(until="2026-11-26T12:00:00Z") == (RETIRED_TOO_EARLY, "retired too early")


def test_a_reissue_issued_before_the_revocation_is_refused() -> None:
    assert _refusal(issued_at="2026-11-26T12:00:00Z") == (REISSUED_BEFORE_THE_REVOCATION, "before the revocation")


def test_a_replaced_key_without_a_revocation_time_is_refused_as_issued_before_it() -> None:
    keys = {**KEYS, "old": dataclasses.replace(REVOKED, revoked_at=None)}
    assert _refusal(keys=keys)[0] == REISSUED_BEFORE_THE_REVOCATION


def test_the_codes_are_the_ones_every_kind_of_statement_refuses_with() -> None:
    assert reasons.REPLACED_KEY_NOT_TRUSTED == REPLACED_KEY_NOT_TRUSTED == "replaced_key_not_trusted"
