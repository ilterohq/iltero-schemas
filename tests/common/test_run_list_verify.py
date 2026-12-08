"""A run list is relied on only when a trusted key of the run list purpose signed exactly its canonical payload while
the key was valid, and a run list signed with a revoked key is read only to be compared with its re-issue."""

from __future__ import annotations

import dataclasses
import json
from typing import Any

import pytest

from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.run_list import (
    RUN_LIST_DOES_NOT_HOLD,
    RunListError,
    envelope,
    read_run_list_for_comparison,
    statement_payload,
    verify_run_list,
)
from iltero_schemas.signing.envelope import dsse_signing_input
from iltero_schemas.trust import SigningKey
from tests.run_lists import changed, document, predicate, signed, statement
from tests.server_runs import verify_es256
from tests.statements import Signer

KEY_ID = "dev-run-list-test"
SUCCESSOR_ID = "dev-run-list-test-successor"
SIGNER, SUCCESSOR = Signer(), Signer()
REISSUED_AT = "2027-01-12T00:00:00Z"
KEYS: dict[str, SigningKey] = {
    KEY_ID: SIGNER.key(key_id=KEY_ID, purpose="run_list"),
    SUCCESSOR_ID: dataclasses.replace(
        SUCCESSOR.key(key_id=SUCCESSOR_ID, purpose="run_list"), valid_from="2027-01-01T00:00:00Z"
    ),
}
REVOKED = dataclasses.replace(
    KEYS[KEY_ID],
    status="revoked",
    retired_at="2027-01-09T00:00:00Z",
    revoked_at="2027-01-10T00:00:00Z",
    revocation_reason="key_compromised",
)
AFTER_REVOCATION = {**KEYS, KEY_ID: REVOKED}
VALUE = document("2026-10")
DATA = signed(VALUE, SIGNER)


def _reason(data: bytes, keys: dict[str, SigningKey]) -> tuple[str, str]:
    with pytest.raises(RunListError) as refused:
        verify_run_list(data, keys, verify_es256)
    return refused.value.reason, str(refused.value)


def _reissue(replaced_key_id: str = KEY_ID, at: str = REISSUED_AT) -> bytes:
    original = digest(statement_payload(statement(VALUE)))
    replaces = {"digest": original, "key_id": replaced_key_id, "reason": "signing_key_revoked"}
    return signed(changed("2026-10", predicate(replaces=replaces, issued_at=at)), SUCCESSOR, SUCCESSOR_ID)


def test_a_run_list_signed_by_a_trusted_run_list_key_verifies() -> None:
    verified = verify_run_list(DATA, KEYS, verify_es256)
    payload = statement_payload(statement(VALUE))
    assert (verified.payload, verified.digest, verified.key) == (payload, digest(payload), KEYS[KEY_ID])
    assert verified.statement == statement(VALUE)


def test_an_envelope_that_is_not_one_is_refused_before_any_key_is_looked_up() -> None:
    assert _reason(b"not json", {})[0] == "not_json"


def test_a_run_list_signed_by_a_key_the_trust_set_does_not_hold_is_refused() -> None:
    assert _reason(signed(VALUE, SIGNER, "dev-other"), KEYS) == (
        "key_not_trusted",
        "the run list's key is not one the trust set holds",
    )


@pytest.mark.parametrize("purpose", ["run_statement", "check_definitions", "audit_package"])
def test_a_run_list_signed_by_a_key_of_another_purpose_is_refused(purpose: Any) -> None:
    keys = {KEY_ID: SIGNER.key(key_id=KEY_ID, purpose=purpose)}
    assert _reason(DATA, keys) == (
        "key_of_another_purpose",
        "the run list's key is trusted for another purpose than run lists",
    )


def test_a_run_list_signed_by_a_revoked_key_is_refused_and_says_a_reissue_may_exist() -> None:
    assert _reason(DATA, AFTER_REVOCATION) == (
        "key_revoked",
        "the run list's key is revoked, so nothing it signed is trusted; a re-issued run list may exist for this month",
    )


def test_retired_key_still_verifies() -> None:
    retired = dataclasses.replace(KEYS[KEY_ID], status="retired", retired_at="2026-12-31T00:00:00Z")
    assert verify_run_list(DATA, {KEY_ID: retired}, verify_es256).key == retired


def test_a_signature_made_with_another_key_is_refused() -> None:
    assert _reason(signed(VALUE, Signer()), KEYS) == (
        "signature_invalid",
        "the run list's signature does not verify with its key",
    )


def test_a_payload_changed_after_it_was_signed_is_refused_as_a_signature_that_does_not_verify() -> None:
    other = json.loads(signed(changed("2026-10", predicate(issued_at="2026-11-04T00:00:00Z")), SIGNER))
    document_ = json.loads(DATA)
    document_["payload"] = other["payload"]
    assert _reason(json.dumps(document_).encode(), KEYS)[0] == "signature_invalid"


@pytest.mark.parametrize("payload", [b"[]", b"not json", canonical_bytes({"_type": "https://in-toto.io/Statement/v1"})])
def test_a_signed_payload_that_is_not_a_run_list_is_refused(payload: bytes) -> None:
    data = envelope(payload, key_id=KEY_ID, signature=SIGNER.raw_signature(dsse_signing_input(payload)))
    assert _reason(data, KEYS) == (
        "payload_not_a_run_list",
        "the envelope's payload is not a run list this contract reads",
    )


def test_a_signed_payload_that_is_not_its_canonical_json_is_refused() -> None:
    spaced = json.dumps(VALUE, indent=1).encode()
    data = envelope(spaced, key_id=KEY_ID, signature=SIGNER.raw_signature(dsse_signing_input(spaced)))
    assert _reason(data, KEYS)[0] == "payload_not_canonical"


def test_a_run_list_signed_by_a_key_of_another_server_than_the_one_it_names_is_refused() -> None:
    other_server = changed("2026-10", predicate(server="iltero.operator.example"))
    assert _reason(signed(other_server, SIGNER), KEYS) == (
        "key_of_another_server",
        "the run list's key belongs to another server than the one that built it",
    )


@pytest.mark.parametrize(
    "key",
    [
        dataclasses.replace(KEYS[KEY_ID], valid_from="2026-11-04T00:00:00Z"),
        dataclasses.replace(KEYS[KEY_ID], status="retired", retired_at="2026-11-01T00:00:00Z"),
    ],
    ids=["the key's status began after the run list was issued", "the key was retired before the run list was issued"],
)
def test_a_run_list_issued_while_its_key_was_not_valid_is_refused(key: SigningKey) -> None:
    assert _reason(DATA, {KEY_ID: key}) == (
        "key_not_valid_at_the_issue",
        "the run list says it was issued before its key's status began or after its key was retired",
    )


def test_a_run_list_re_issued_after_its_key_was_revoked_verifies() -> None:
    assert verify_run_list(_reissue(), AFTER_REVOCATION, verify_es256).key == KEYS[SUCCESSOR_ID]


@pytest.mark.parametrize(
    ("data", "keys", "reason"),
    [
        (_reissue(SUCCESSOR_ID), AFTER_REVOCATION, "reissued_by_the_replaced_key"),
        (_reissue("dev-other"), AFTER_REVOCATION, "replaced_key_not_trusted"),
        (
            _reissue(),
            {**AFTER_REVOCATION, KEY_ID: dataclasses.replace(REVOKED, purpose="run_statement")},
            "replaced_key_of_another_purpose",
        ),
        (
            _reissue(),
            {**AFTER_REVOCATION, KEY_ID: dataclasses.replace(REVOKED, server="iltero.operator.example")},
            "replaced_key_of_another_server",
        ),
        (_reissue(), KEYS, "replaced_key_not_revoked"),
        (
            _reissue(),
            {**AFTER_REVOCATION, KEY_ID: dataclasses.replace(REVOKED, retired_at="2026-10-15T00:00:00Z")},
            "replaced_key_retired_before_the_period_ended",
        ),
        (_reissue(at="2027-01-05T00:00:00Z"), AFTER_REVOCATION, "reissued_before_the_revocation"),
    ],
    ids=[
        "signed with the key it replaces",
        "replaced key not trusted",
        "replaced key of another purpose",
        "replaced key of another server",
        "replaced key not revoked",
        "replaced key retired before the period ended",
        "issued before the replaced key was revoked",
    ],
)
def test_a_run_list_re_issued_for_a_key_that_does_not_hold_is_refused(
    data: bytes, keys: dict[str, SigningKey], reason: str
) -> None:
    assert _reason(data, keys)[0] == reason
    assert reason in RUN_LIST_DOES_NOT_HOLD


def test_a_re_issue_that_replaces_a_key_without_a_revocation_time_is_refused() -> None:
    keys = {**AFTER_REVOCATION, KEY_ID: dataclasses.replace(REVOKED, revoked_at=None)}
    assert _reason(_reissue(), keys)[0] == "reissued_before_the_revocation"


def test_revoked_list_read_for_comparison_only() -> None:
    compared = read_run_list_for_comparison(DATA, AFTER_REVOCATION, verify_es256)
    assert compared.key == REVOKED
    assert compared.statement == statement(VALUE)
    with pytest.raises(RunListError):
        verify_run_list(DATA, AFTER_REVOCATION, verify_es256)


def test_a_run_list_read_for_comparison_still_needs_its_signature_purpose_and_server() -> None:
    with pytest.raises(RunListError) as refused:
        read_run_list_for_comparison(signed(VALUE, Signer()), AFTER_REVOCATION, verify_es256)
    assert refused.value.reason == "signature_invalid"
    with pytest.raises(RunListError) as refused:
        read_run_list_for_comparison(
            DATA, {KEY_ID: dataclasses.replace(REVOKED, purpose="run_statement")}, verify_es256
        )
    assert refused.value.reason == "key_of_another_purpose"
    with pytest.raises(RunListError) as refused:
        read_run_list_for_comparison(DATA, {}, verify_es256)
    assert refused.value.reason == "key_not_trusted"
    other = signed(changed("2026-10", predicate(server="iltero.operator.example")), SIGNER)
    with pytest.raises(RunListError) as refused:
        read_run_list_for_comparison(other, AFTER_REVOCATION, verify_es256)
    assert refused.value.reason == "key_of_another_server"
