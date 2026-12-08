"""A re-issued run list holds what the run list it replaces held, and is issued after it."""

from __future__ import annotations

from typing import Any

import pytest

from iltero_schemas.canonical import digest
from iltero_schemas.run_list import (
    REISSUE_DIFFERENCES,
    RunListError,
    run_list_content_digest,
    run_list_reissue_differences,
    statement_payload,
)
from iltero_schemas.run_list.reissue import reissue_differences_between
from tests.run_lists import changed, document, head, predicate, signed, statement
from tests.statements import Signer

SIGNER = Signer()
KEY_ID = "dev-run-list-test"
OTHER_DIGEST = "sha256:" + "0" * 63 + "1"
REPLACED = signed(document("2026-10"), SIGNER)
REPLACED_DIGEST = digest(statement_payload(statement(document("2026-10"))))


def _reissue(*edits: Any, replaces: dict[str, str] | None = None, issued_at: str = "2027-01-12T00:00:00Z") -> Any:
    named = replaces or {"digest": REPLACED_DIGEST, "key_id": KEY_ID, "reason": "signing_key_revoked"}
    return statement(changed("2026-10", predicate(replaces=named, issued_at=issued_at), *edits))


def _codes(reissued: Any) -> list[str]:
    return [difference.reason for difference in run_list_reissue_differences(REPLACED, reissued)]


def test_reissue_keeps_content() -> None:
    reissued = _reissue()
    assert run_list_content_digest(reissued) == run_list_content_digest(statement(document("2026-10")))
    assert _codes(reissued) == []


def test_a_re_issue_naming_another_replaced_digest_differs() -> None:
    other = {"digest": OTHER_DIGEST, "key_id": KEY_ID, "reason": "signing_key_revoked"}
    assert _codes(_reissue(replaces=other)) == ["replaced_digest_differs"]


def test_a_re_issue_naming_another_replaced_key_differs() -> None:
    other = {"digest": REPLACED_DIGEST, "key_id": "dev-other", "reason": "signing_key_revoked"}
    assert _codes(_reissue(replaces=other)) == ["replaced_key_differs"]


def test_a_re_issue_with_another_ledger_head_differs_in_content() -> None:
    assert _codes(_reissue(head(2999))) == ["content_differs"]


def test_a_re_issue_with_another_run_differs_in_content() -> None:
    def other_production(value: dict[str, Any]) -> None:
        value["predicate"]["runs"][0]["production"] = False

    assert _codes(_reissue(other_production)) == ["content_differs"]


@pytest.mark.parametrize("issued_at", ["2026-11-03T01:00:00Z", "2026-11-03T00:30:00Z"])
def test_a_re_issue_not_issued_after_the_run_list_it_replaces_differs(issued_at: str) -> None:
    assert _codes(_reissue(issued_at=issued_at)) == ["not_issued_after_the_run_list_it_replaces"]


def test_every_difference_is_given_in_order_with_its_sentence() -> None:
    other = {"digest": OTHER_DIGEST, "key_id": "dev-other", "reason": "signing_key_revoked"}
    found = run_list_reissue_differences(
        REPLACED, _reissue(head(2999), replaces=other, issued_at="2026-11-03T01:00:00Z")
    )
    assert [difference.reason for difference in found] == [
        "replaced_digest_differs",
        "replaced_key_differs",
        "content_differs",
        "not_issued_after_the_run_list_it_replaces",
    ]
    assert {difference.reason for difference in found} == REISSUE_DIFFERENCES
    assert found[0].problem == "the run list given is not the one the re-issued run list replaces: its digest differs"


def test_a_run_list_that_replaces_none_is_refused_as_a_re_issue() -> None:
    with pytest.raises(ValueError, match="names no run list it replaces"):
        run_list_reissue_differences(REPLACED, statement(document("2026-10")))


def test_a_replaced_envelope_that_is_not_a_run_list_is_refused() -> None:
    with pytest.raises(RunListError):
        run_list_reissue_differences(b"not json", _reissue())


def test_the_differences_between_statements_are_those_of_the_envelope() -> None:
    replaced = statement(document("2026-10"))
    assert reissue_differences_between(replaced, REPLACED_DIGEST, KEY_ID, _reissue()) == []
