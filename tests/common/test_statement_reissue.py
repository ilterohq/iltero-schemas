"""A re-issued run statement holds the subjects and predicate of the statement it replaces, beside what it replaces and
when it was re-issued, and names the key that signed that statement."""

from __future__ import annotations

import json
from typing import Any

import pytest

from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.run_statement import RunStatement
from iltero_schemas.statement import (
    REISSUE_DIFFERENCES,
    RunStatementError,
    read_envelope,
    read_run_statement,
    reissue_differences,
)
from tests.conftest import VECTORS
from tests.statements import Signer, payload_of, statement_document, statement_parts

PAYLOAD = payload_of()
SIGNER = Signer()
KEY_ID = "dev-server-signing-key"
ENVELOPE = SIGNER.envelope(PAYLOAD, key_id=KEY_ID)
OTHER = "sha256:" + "0" * 63 + "1"
REISSUED_AT = "2026-11-27T12:00:00Z"
CASES = json.loads((VECTORS / "run_statement_reissues" / "cases.json").read_text(encoding="utf-8"))


def _reissue(
    replaced_digest: str = digest(PAYLOAD), *, key_id: str = KEY_ID, at: str = REISSUED_AT, **changes: Any
) -> RunStatement:
    """The deployed record's statement re-issued at ``at`` to replace ``replaced_digest`` signed with ``key_id``, its
    run changed by ``changes``."""
    subjects, predicate = statement_parts()
    predicate["run"].update(changes)
    predicate["replaces"] = {"digest": replaced_digest, "key_id": key_id, "reason": "signing_key_revoked"}
    predicate["reissued_at"] = at
    return RunStatement.model_validate(statement_document(subjects, predicate))


def _envelope_of(statement: RunStatement, key_id: str) -> bytes:
    return SIGNER.envelope(canonical_bytes(statement.model_dump(mode="json", by_alias=True)), key_id=key_id)


def _reasons(replaced: bytes, reissued: RunStatement) -> list[str]:
    return [found.reason for found in reissue_differences(replaced, reissued)]


def test_a_reissue_of_the_same_subjects_and_predicate_differs_in_nothing() -> None:
    assert reissue_differences(ENVELOPE, _reissue()) == []


def test_a_reissue_naming_another_digest_than_the_replaced_statement_differs() -> None:
    (found,) = reissue_differences(ENVELOPE, _reissue(OTHER))
    assert (found.reason, found.problem) == (
        "replaced_digest_differs",
        "the run statement given is not the one the re-issued run statement replaces: its digest differs",
    )


def test_a_reissue_naming_another_key_than_the_one_that_signed_the_replaced_statement_differs() -> None:
    (found,) = reissue_differences(ENVELOPE, _reissue(key_id="dev-other"))
    assert (found.reason, found.problem) == (
        "replaced_key_differs",
        "the run statement given was signed with another key than the one the re-issued run statement names",
    )


def test_a_reissue_made_before_the_reissue_it_replaces_differs() -> None:
    first = _envelope_of(_reissue(), "dev-successor")
    earlier = _reissue(digest(read_envelope(first).payload), key_id="dev-successor", at="2026-11-27T06:00:00Z")
    (found,) = reissue_differences(first, earlier)
    assert (found.reason, found.problem) == (
        "reissued_before_the_statement_it_replaces",
        "the re-issued run statement says it was issued before the statement it replaces",
    )


def test_a_reissue_stating_another_predicate_field_names_the_field() -> None:
    (found,) = reissue_differences(ENVELOPE, _reissue(environment="staging"))
    assert (found.reason, found.problem) == (
        "predicate_differs",
        "the re-issued run statement's predicate field run differs from the statement it replaces",
    )


def test_a_reissue_naming_other_subjects_differs() -> None:
    subjects, predicate = statement_parts()
    predicate["units"][0]["stages"][-1]["accepted_records"][0]["digest"] = OTHER
    subjects[0]["digest"]["sha256"] = OTHER.removeprefix("sha256:")
    replaced = canonical_bytes(statement_document(subjects, predicate))
    found = reissue_differences(SIGNER.envelope(replaced, key_id=KEY_ID), _reissue(digest(replaced)))
    assert [each.reason for each in found] == ["subjects_differ", "predicate_differs"]
    assert found[0].problem == "the re-issued run statement names other subjects than the one it replaces"


def test_a_reissue_of_a_reissue_compares_everything_but_what_each_replaces() -> None:
    first = _envelope_of(_reissue(), "dev-successor")
    second = _reissue(digest(read_envelope(first).payload), key_id="dev-successor", at="2026-11-29T12:00:00Z")
    assert second.predicate.replaces != read_run_statement(read_envelope(first).payload).predicate.replaces
    assert reissue_differences(first, second) == []


def test_a_statement_that_replaces_none_is_not_a_reissue() -> None:
    with pytest.raises(ValueError, match="names no statement it replaces"):
        reissue_differences(ENVELOPE, read_run_statement(PAYLOAD))


def test_a_replaced_statement_that_is_not_an_envelope_is_refused() -> None:
    with pytest.raises(RunStatementError) as refused:
        reissue_differences(PAYLOAD, _reissue())
    assert refused.value.reason == "not_an_envelope"


def test_a_replaced_envelope_whose_payload_is_not_a_run_statement_is_refused() -> None:
    with pytest.raises(RunStatementError) as refused:
        reissue_differences(SIGNER.envelope(b"not json", key_id=KEY_ID), _reissue())
    assert refused.value.reason == "payload_not_a_run_statement"


def test_every_vector_case_names_known_codes_and_each_case_once() -> None:
    names = [case["name"] for case in CASES]
    assert len(names) == len(set(names))
    assert {reason for case in CASES for reason in case["differences"]} == REISSUE_DIFFERENCES


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_each_vector_case_gives_the_differences_it_names(case: dict[str, Any]) -> None:
    replaced = json.dumps(case["replaced"]).encode("utf-8")
    reissued = read_run_statement(read_envelope(json.dumps(case["reissued"]).encode("utf-8")).payload)
    assert _reasons(replaced, reissued) == case["differences"]
