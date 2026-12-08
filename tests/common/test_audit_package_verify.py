"""An audit package statement is relied on only when a trusted key of the audit package purpose signed exactly its
canonical payload, while the key was valid."""

from __future__ import annotations

import dataclasses
import json
from typing import Any

import pytest

from iltero_schemas.audit_package import (
    AUDIT_PACKAGE_DOES_NOT_HOLD,
    AuditPackageError,
    audit_package_payload,
    read_audit_package_statement,
    verify_audit_package_statement,
)
from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.audit_package import AuditPackagePredicate
from iltero_schemas.trust import SigningKey
from tests.server_runs import verify_es256
from tests.statements import Signer

KEY_ID = "dev-audit-package-test"
SUCCESSOR_ID = "dev-audit-package-test-successor"
SIGNER, SUCCESSOR = Signer(), Signer()
ISSUED_AT = "2026-11-02T00:00:00Z"
REISSUED_AT = "2026-11-27T12:00:00Z"
KEYS: dict[str, SigningKey] = {
    KEY_ID: SIGNER.key(key_id=KEY_ID, purpose="audit_package"),
    SUCCESSOR_ID: dataclasses.replace(
        SUCCESSOR.key(key_id=SUCCESSOR_ID, purpose="audit_package"), valid_from="2026-11-26T00:00:00Z"
    ),
}
REVOKED = dataclasses.replace(
    KEYS[KEY_ID],
    status="revoked",
    retired_at="2026-11-26T00:00:00Z",
    revoked_at="2026-11-27T00:00:00Z",
    revocation_reason="key_compromised",
)
AFTER_REVOCATION = {**KEYS, KEY_ID: REVOKED}


def _payload(issued_at: str = ISSUED_AT, replaces: dict[str, str] | None = None, server: str = "development") -> bytes:
    predicate = AuditPackagePredicate.model_validate(
        {
            "package_id": "6e0a1f52-9b3d-4c7e-8a41-5d2c7f9e0b13",
            "server": server,
            "organization_id": "c4b2a9e1-3f58-4d6a-b7c0-1e8d5a2f9c46",
            "period_start": "2026-10-01T00:00:00Z",
            "period_end": "2026-11-01T00:00:00Z",
            "issued_at": issued_at,
            "replaces": replaces,
        }
    )
    return audit_package_payload([], predicate).payload


PAYLOAD = _payload()


def _reason(data: bytes, keys: dict[str, SigningKey]) -> tuple[str, str]:
    with pytest.raises(AuditPackageError) as refused:
        verify_audit_package_statement(data, keys, verify_es256)
    return refused.value.reason, str(refused.value)


def _reissue(replaced_key_id: str = KEY_ID, reason: str = "signing_key_revoked", at: str = REISSUED_AT) -> bytes:
    replaces = {"digest": digest(PAYLOAD), "key_id": replaced_key_id, "reason": reason}
    return SUCCESSOR.envelope(_payload(at, replaces), key_id=SUCCESSOR_ID)


def test_a_statement_signed_by_a_trusted_audit_package_key_verifies() -> None:
    verified = verify_audit_package_statement(SIGNER.envelope(PAYLOAD, key_id=KEY_ID), KEYS, verify_es256)
    assert (verified.payload, verified.digest, verified.key) == (PAYLOAD, digest(PAYLOAD), KEYS[KEY_ID])
    assert verified.statement == read_audit_package_statement(PAYLOAD)


def test_an_envelope_that_is_not_one_is_refused_before_any_key_is_looked_up() -> None:
    assert _reason(b"not json", {})[0] == "not_json"


def test_a_statement_signed_by_a_key_the_trust_set_does_not_hold_is_refused() -> None:
    assert _reason(SIGNER.envelope(PAYLOAD, key_id="dev-other"), KEYS) == (
        "key_not_trusted",
        "the audit package's key is not one the trust set holds",
    )


@pytest.mark.parametrize("purpose", ["run_statement", "check_definitions", "run_list"])
def test_a_statement_signed_by_a_key_of_another_purpose_is_refused(purpose: Any) -> None:
    keys = {KEY_ID: SIGNER.key(key_id=KEY_ID, purpose=purpose)}
    assert _reason(SIGNER.envelope(PAYLOAD, key_id=KEY_ID), keys) == (
        "key_of_another_purpose",
        "the audit package's key is trusted for another purpose than audit packages",
    )


def test_the_purpose_of_the_key_is_refused_before_the_signature_is_checked() -> None:
    keys = {KEY_ID: SIGNER.key(key_id=KEY_ID, purpose="run_statement")}
    assert _reason(Signer().envelope(PAYLOAD, key_id=KEY_ID), keys)[0] == "key_of_another_purpose"


def test_a_statement_signed_by_a_revoked_key_is_refused_and_says_a_reissue_may_exist() -> None:
    assert _reason(SIGNER.envelope(PAYLOAD, key_id=KEY_ID), AFTER_REVOCATION) == (
        "key_revoked",
        "the audit package's key is revoked, so nothing it signed is trusted; a re-issued audit package may exist for "
        "this period",
    )


def test_a_statement_signed_by_a_retired_key_still_verifies() -> None:
    retired = dataclasses.replace(KEYS[KEY_ID], status="retired", retired_at="2026-11-26T00:00:00Z")
    assert verify_audit_package_statement(SIGNER.envelope(PAYLOAD, key_id=KEY_ID), {KEY_ID: retired}, verify_es256)


def test_a_signature_made_with_another_key_is_refused() -> None:
    assert _reason(Signer().envelope(PAYLOAD, key_id=KEY_ID), KEYS) == (
        "signature_invalid",
        "the audit package's signature does not verify with its key",
    )


def test_a_payload_changed_after_it_was_signed_is_refused_as_a_signature_that_does_not_verify() -> None:
    document = json.loads(SIGNER.envelope(PAYLOAD, key_id=KEY_ID))
    document["payload"] = json.loads(SIGNER.envelope(_payload(REISSUED_AT), key_id=KEY_ID))["payload"]
    assert _reason(json.dumps(document).encode("utf-8"), KEYS)[0] == "signature_invalid"


def test_the_payload_is_read_only_after_its_signature_verifies() -> None:
    assert _reason(Signer().envelope(b"[]", key_id=KEY_ID), KEYS)[0] == "signature_invalid"


@pytest.mark.parametrize("payload", [b"[]", b"not json", b'{"_type": "https://in-toto.io/Statement/v1"}'])
def test_a_signed_payload_that_is_not_an_audit_package_statement_is_refused(payload: bytes) -> None:
    assert _reason(SIGNER.envelope(payload, key_id=KEY_ID), KEYS) == (
        "payload_not_an_audit_package",
        "the envelope's payload is not an audit package statement this contract reads",
    )


def test_a_signed_payload_with_the_predicate_type_of_a_run_statement_is_refused() -> None:
    changed = json.loads(PAYLOAD)
    changed["predicateType"] = "https://iltero.com/statements/run-close/v1"
    refused = _reason(SIGNER.envelope(canonical_bytes(changed), key_id=KEY_ID), KEYS)
    assert refused[0] == "payload_not_an_audit_package"


def test_a_signed_payload_that_is_not_its_canonical_json_is_refused() -> None:
    spaced = json.dumps(json.loads(PAYLOAD), indent=1).encode("utf-8")
    assert _reason(SIGNER.envelope(spaced, key_id=KEY_ID), KEYS)[0] == "payload_not_canonical"


def test_a_statement_signed_by_a_key_of_another_server_than_the_one_it_names_is_refused() -> None:
    assert _reason(SIGNER.envelope(_payload(server="iltero.operator.example"), key_id=KEY_ID), KEYS) == (
        "key_of_another_server",
        "the audit package's key belongs to another server than the one that built it",
    )


@pytest.mark.parametrize(
    "key",
    [
        dataclasses.replace(KEYS[KEY_ID], valid_from="2026-11-03T00:00:00Z"),
        dataclasses.replace(KEYS[KEY_ID], status="retired", retired_at="2026-11-01T00:00:00Z"),
    ],
    ids=["the key's status began after the package was issued", "the key was retired before the package was issued"],
)
def test_a_statement_issued_while_its_key_was_not_valid_is_refused(key: SigningKey) -> None:
    assert _reason(SIGNER.envelope(PAYLOAD, key_id=KEY_ID), {KEY_ID: key}) == (
        "key_not_valid_at_the_issue",
        "the audit package says it was issued before its key's status began or after its key was retired",
    )


def test_a_package_re_issued_after_its_key_was_revoked_verifies() -> None:
    verified = verify_audit_package_statement(_reissue(), AFTER_REVOCATION, verify_es256)
    assert verified.key == KEYS[SUCCESSOR_ID]


def test_a_package_re_issued_after_its_key_was_revoked_is_checked_against_the_issue_time_of_its_own_key() -> None:
    assert _reason(_reissue(at="2026-11-25T00:00:00Z"), AFTER_REVOCATION)[0] == "key_not_valid_at_the_issue"


@pytest.mark.parametrize(
    ("data", "keys", "reason", "message"),
    [
        (
            _reissue(SUCCESSOR_ID),
            AFTER_REVOCATION,
            "reissued_by_the_replaced_key",
            "the re-issued audit package is signed with the key of the audit package it replaces",
        ),
        (
            _reissue("dev-other"),
            AFTER_REVOCATION,
            "replaced_key_not_trusted",
            "the key of the audit package it replaces is not one the trust set holds",
        ),
        (
            _reissue(),
            {**AFTER_REVOCATION, KEY_ID: dataclasses.replace(REVOKED, purpose="run_statement")},
            "replaced_key_of_another_purpose",
            "the key of the audit package it replaces is trusted for another purpose than audit packages",
        ),
        (
            _reissue(),
            {**AFTER_REVOCATION, KEY_ID: dataclasses.replace(REVOKED, server="iltero.operator.example")},
            "replaced_key_of_another_server",
            "the key of the audit package it replaces belongs to another server",
        ),
        (
            _reissue(),
            KEYS,
            "replaced_key_not_revoked",
            "the key of the audit package it replaces is not revoked, so that audit package still stands",
        ),
        (
            _reissue(),
            {**AFTER_REVOCATION, KEY_ID: dataclasses.replace(REVOKED, retired_at="2026-10-31T23:59:59Z")},
            "replaced_key_retired_before_the_period_ended",
            "the key of the audit package it replaces was retired or revoked before the package's period ended",
        ),
        (
            _reissue(),
            {**AFTER_REVOCATION, KEY_ID: dataclasses.replace(REVOKED, revoked_at="2026-11-28T00:00:00Z")},
            "reissued_before_the_revocation",
            "the re-issued audit package says it was issued before the key it replaces was revoked",
        ),
        (
            _reissue(),
            {**AFTER_REVOCATION, KEY_ID: dataclasses.replace(REVOKED, revoked_at=None)},
            "reissued_before_the_revocation",
            "the re-issued audit package says it was issued before the key it replaces was revoked",
        ),
    ],
    ids=[
        "signed with the key it replaces",
        "replaced key not held",
        "replaced key of another purpose",
        "replaced key of another server",
        "replaced key not revoked",
        "replaced key retired before the period ended",
        "re-issued before the revocation",
        "replaced key names no revocation time",
    ],
)
def test_a_package_re_issued_for_a_revoked_key_is_refused_with_its_reason_and_sentence(
    data: bytes, keys: dict[str, SigningKey], reason: str, message: str
) -> None:
    assert _reason(data, keys) == (reason, message)


def test_a_package_re_issued_at_the_moment_its_replaced_key_was_revoked_verifies() -> None:
    revoked = dataclasses.replace(REVOKED, revoked_at=REISSUED_AT)
    assert verify_audit_package_statement(_reissue(), {**AFTER_REVOCATION, KEY_ID: revoked}, verify_es256)


def test_a_package_re_issued_with_its_replaced_key_retired_at_the_end_of_the_period_verifies() -> None:
    retired = dataclasses.replace(REVOKED, retired_at="2026-11-01T00:00:00Z")
    assert verify_audit_package_statement(_reissue(), {**AFTER_REVOCATION, KEY_ID: retired}, verify_es256)


def test_a_package_made_again_checks_nothing_about_the_key_of_the_package_it_replaces() -> None:
    for replaced in (KEY_ID, SUCCESSOR_ID, "dev-other"):
        data = _reissue(replaced, reason="rebuilt")
        assert verify_audit_package_statement(data, KEYS, verify_es256).key == KEYS[SUCCESSOR_ID]


def test_a_package_made_again_signed_with_the_key_it_replaces_verifies() -> None:
    replaces = {"digest": digest(PAYLOAD), "key_id": KEY_ID, "reason": "rebuilt"}
    data = SIGNER.envelope(_payload("2026-11-05T00:00:00Z", replaces), key_id=KEY_ID)
    assert verify_audit_package_statement(data, KEYS, verify_es256).key == KEYS[KEY_ID]


def test_every_refusal_of_a_signed_statement_that_does_not_hold_is_one_the_verifier_gives() -> None:
    given = {
        "key_not_trusted",
        "key_of_another_purpose",
        "key_revoked",
        "signature_invalid",
        "key_of_another_server",
        "key_not_valid_at_the_issue",
        "reissued_by_the_replaced_key",
        "replaced_key_not_trusted",
        "replaced_key_of_another_purpose",
        "replaced_key_of_another_server",
        "replaced_key_not_revoked",
        "replaced_key_retired_before_the_period_ended",
        "reissued_before_the_revocation",
    }
    assert AUDIT_PACKAGE_DOES_NOT_HOLD == given | {"not_exactly_one_signature"}
