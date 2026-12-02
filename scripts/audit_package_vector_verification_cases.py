"""The signed audit package statements the verifier refuses or accepts, for ``sign_run_statement_vectors.py``: each case
of ``audit_packages_invalid/signed_cases.json`` gives the envelope, the trust set (``audit_packages/trust_sets.json``)
it is verified under, and the reason code and message ``verify_audit_package_statement`` refuses it with; each case of
``audit_packages_valid/cases.json`` gives an envelope and the trust set it verifies under. ``cases`` and
``accepted_cases`` check each against the verifier before they give any."""

from __future__ import annotations

import base64
import json
from collections.abc import Mapping
from typing import Any

from audit_package_vector_builders import REBUILT_AT, REISSUED_AT, SamplePackage
from es256 import verify_es256
from run_statement_vector_builders import Signer

from iltero_schemas.audit_package import AuditPackageError, envelope, read_envelope, verify_audit_package_statement
from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.trust import SigningKey
from iltero_schemas.vectors.vector_run_statements import (
    AUDIT_PACKAGE_KEY_ID,
    RUN_STATEMENT_KEY_ID,
    SUCCESSOR_AUDIT_PACKAGE_KEY_ID,
)

# A key id the trust set does not hold, and the predicate type of a run statement.
UNKNOWN_KEY_ID = "dev-audit-packages-unknown"
RUN_STATEMENT_PREDICATE_TYPE = "https://iltero.com/statements/run-close/v1"
# The id of a key of the check definitions purpose in the development trust file.
CHECK_DEFINITIONS_KEY_ID = "dev-signing-key-vectors"


def _changed(envelope: Mapping[str, Any], **predicate: str) -> dict[str, Any]:
    """``envelope`` with its payload's predicate fields changed, and the signature left as it was."""
    payload = json.loads(base64.b64decode(envelope["payload"]))
    payload["predicate"].update(predicate)
    changed: dict[str, Any] = {**envelope, "payload": base64.b64encode(canonical_bytes(payload)).decode("ascii")}
    return changed


def cases(
    sample: SamplePackage, run_statement_signer: Signer, trust_sets: Mapping[str, Mapping[str, SigningKey]]
) -> list[dict[str, Any]]:
    """The signed cases of ``sample``, each checked against ``trust_sets``: ``run_statement_signer`` holds
    ``RUN_STATEMENT_KEY_ID``."""
    valid = json.loads(sample.valid)
    payload = read_envelope(sample.valid).payload

    def reissue(replaced_key_id: str) -> dict[str, Any]:
        replaces = {**sample.replacing("signing_key_revoked"), "key_id": replaced_key_id}
        signed: dict[str, Any] = json.loads(
            sample.signed(sample.successor, SUCCESSOR_AUDIT_PACKAGE_KEY_ID, REISSUED_AT, replaces)
        )
        return signed

    payload_with_a_run_statement_type = json.loads(payload)
    payload_with_a_run_statement_type["predicateType"] = RUN_STATEMENT_PREDICATE_TYPE
    spaced = json.dumps(json.loads(payload), indent=1).encode("utf-8")
    listed: list[tuple[str, Any, str, str]] = [
        (
            "statement_with_a_changed_package_id",
            _changed(valid, package_id="0" * 36),
            "development",
            "signature_invalid",
        ),
        (
            "statement_with_the_predicate_type_of_a_run_statement",
            sample.signer.envelope(canonical_bytes(payload_with_a_run_statement_type), key_id=AUDIT_PACKAGE_KEY_ID),
            "development",
            "payload_not_an_audit_package",
        ),
        (
            "statement_signed_with_a_run_statement_key",
            run_statement_signer.envelope(payload, key_id=RUN_STATEMENT_KEY_ID),
            "development",
            "key_of_another_purpose",
        ),
        (
            "statement_signed_with_a_check_definitions_key",
            run_statement_signer.envelope(payload, key_id=CHECK_DEFINITIONS_KEY_ID),
            "development",
            "key_of_another_purpose",
        ),
        (
            "statement_signed_with_a_key_the_trust_set_does_not_hold",
            valid,
            "audit_package_key_not_held",
            "key_not_trusted",
        ),
        (
            "statement_with_a_payload_that_is_not_canonical",
            envelope(spaced, key_id=AUDIT_PACKAGE_KEY_ID, signature=sample.signer.signature(spaced)),
            "development",
            "payload_not_canonical",
        ),
        (
            "statement_signed_twice",
            {**valid, "signatures": valid["signatures"] * 2},
            "development",
            "not_exactly_one_signature",
        ),
        ("statement_signed_with_a_revoked_key", valid, "audit_package_key_revoked", "key_revoked"),
        (
            "statement_signed_with_a_key_of_another_server",
            valid,
            "audit_package_key_of_another_server",
            "key_of_another_server",
        ),
        (
            "statement_issued_before_its_key_status_began",
            valid,
            "audit_package_key_valid_from_after_the_issue",
            "key_not_valid_at_the_issue",
        ),
        (
            "statement_issued_after_its_key_was_retired",
            valid,
            "audit_package_key_retired_before_the_issue",
            "key_not_valid_at_the_issue",
        ),
        (
            "reissue_replacing_a_key_the_trust_set_does_not_hold",
            reissue(UNKNOWN_KEY_ID),
            "audit_package_key_revoked",
            "replaced_key_not_trusted",
        ),
        (
            "reissue_replacing_a_key_of_another_purpose",
            reissue(RUN_STATEMENT_KEY_ID),
            "audit_package_key_revoked",
            "replaced_key_of_another_purpose",
        ),
        (
            "reissue_replacing_a_key_of_another_server",
            reissue(AUDIT_PACKAGE_KEY_ID),
            "audit_package_replaced_key_of_another_server",
            "replaced_key_of_another_server",
        ),
        (
            "reissue_replacing_a_key_that_is_not_revoked",
            reissue(AUDIT_PACKAGE_KEY_ID),
            "development",
            "replaced_key_not_revoked",
        ),
        (
            "reissue_signed_with_the_key_it_replaces",
            reissue(SUCCESSOR_AUDIT_PACKAGE_KEY_ID),
            "audit_package_key_revoked",
            "reissued_by_the_replaced_key",
        ),
        (
            "reissue_replacing_a_key_retired_before_the_period_ended",
            reissue(AUDIT_PACKAGE_KEY_ID),
            "audit_package_replaced_key_retired_before_the_period_ended",
            "replaced_key_retired_before_the_period_ended",
        ),
        (
            "reissue_made_before_the_key_it_replaces_was_revoked",
            reissue(AUDIT_PACKAGE_KEY_ID),
            "audit_package_key_revoked_after_the_reissue",
            "reissued_before_the_revocation",
        ),
    ]
    found = []
    for name, signed, trust_set, reason in listed:
        data = signed if isinstance(signed, bytes) else json.dumps(signed).encode("utf-8")
        try:
            verify_audit_package_statement(data, trust_sets[trust_set], verify_es256)
        except AuditPackageError as error:
            if error.reason != reason:
                raise ValueError(f"the case {name} is refused as {error.reason}, not {reason}") from None
            found.append(
                {
                    "name": name,
                    "envelope": json.loads(data),
                    "trust_set": trust_set,
                    "reason": reason,
                    "message": str(error),
                }
            )
        else:
            raise ValueError(f"the case {name} verifies")
    return found


def accepted_cases(sample: SamplePackage, trust_sets: Mapping[str, Mapping[str, SigningKey]]) -> list[dict[str, Any]]:
    """The signed cases of ``sample`` the verifier accepts, each checked against ``trust_sets``."""
    statements = sample.statements()

    def rebuilt(replaced_key_id: str, signer: Signer, key_id: str, at: str) -> dict[str, Any]:
        replaces = sample.replacing("rebuilt", key_id=replaced_key_id)
        made: dict[str, Any] = json.loads(sample.signed(signer, key_id, at, replaces))
        return made

    listed: list[tuple[str, dict[str, Any], str]] = [
        ("statement_signed_with_a_key_the_trust_set_holds", statements["valid"], "development"),
        (
            "statement_signed_with_a_retired_key_issued_before_it_was_retired",
            statements["valid"],
            "audit_package_key_retired_after_the_issue",
        ),
        (
            "package_made_again_signed_with_the_key_it_replaces",
            statements["reissued_rebuilt"],
            "development",
        ),
        (
            "package_made_again_replacing_a_key_the_trust_set_does_not_hold",
            rebuilt(UNKNOWN_KEY_ID, sample.signer, AUDIT_PACKAGE_KEY_ID, REBUILT_AT),
            "development",
        ),
        (
            "package_made_again_replacing_a_revoked_key",
            rebuilt(AUDIT_PACKAGE_KEY_ID, sample.successor, SUCCESSOR_AUDIT_PACKAGE_KEY_ID, REISSUED_AT),
            "audit_package_key_revoked",
        ),
        (
            "reissue_for_a_revoked_key",
            statements["reissued_signing_key_revoked"],
            "audit_package_key_revoked",
        ),
        (
            "reissue_made_at_the_moment_the_key_it_replaces_was_revoked",
            statements["reissued_signing_key_revoked"],
            "audit_package_key_revoked_at_the_reissue",
        ),
    ]
    for _name, signed, trust_set in listed:
        verify_audit_package_statement(json.dumps(signed).encode("utf-8"), trust_sets[trust_set], verify_es256)
    return [{"name": name, "envelope": signed, "trust_set": trust_set} for name, signed, trust_set in listed]
