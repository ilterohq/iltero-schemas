"""A re-issued audit package is compared with the package it replaces: the vectors give each difference and each clean
re-issue, and a statement that replaces none is refused."""

from __future__ import annotations

import json
from typing import Any

import pytest

from iltero_schemas.audit_package import (
    REISSUE_DIFFERENCES,
    AuditPackageError,
    audit_package_reissue_differences,
    read_audit_package_statement,
    read_envelope,
)
from tests.conftest import VECTORS

CASES = json.loads((VECTORS / "audit_package_reissues" / "cases.json").read_text(encoding="utf-8"))


def _statement(envelope: dict[str, Any]) -> Any:
    return read_audit_package_statement(read_envelope(json.dumps(envelope).encode()).payload)


def _differences(case: dict[str, Any]) -> list[Any]:
    return audit_package_reissue_differences(json.dumps(case["replaced"]).encode(), _statement(case["reissued"]))


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_each_case_gives_its_differences_in_order_with_their_sentences(case: dict[str, Any]) -> None:
    found = _differences(case)
    assert [difference.reason for difference in found] == case["differences"]
    assert [difference.problem for difference in found] == case["problems"]
    assert {difference.reason for difference in found} <= REISSUE_DIFFERENCES


def test_there_is_a_clean_case_for_each_reason_and_one_case_for_each_difference() -> None:
    clean = {_statement(case["reissued"]).predicate.replaces.reason for case in CASES if not case["differences"]}
    assert clean == {"signing_key_revoked", "rebuilt"}
    assert {code for case in CASES for code in case["differences"]} == REISSUE_DIFFERENCES


def test_a_difference_in_the_predicate_names_the_field() -> None:
    problems = {
        problem
        for case in CASES
        for problem in case["problems"]
        if "differs from the audit package it replaces" in problem
    }
    assert problems == {
        f"the re-issued audit package's {field} differs from the audit package it replaces"
        for field in ("package_id", "server", "organization_id", "period_start", "period_end")
    }


def test_a_package_made_again_may_list_other_files_and_one_re_issued_for_a_revoked_key_may_not() -> None:
    by_name = {case["name"]: case["differences"] for case in CASES}
    assert by_name["package_made_again_listing_other_files"] == []
    assert by_name["reissue_for_a_revoked_key_listing_other_files"] == ["subjects_differ"]


def test_a_statement_that_replaces_no_package_is_refused() -> None:
    first = CASES[0]["replaced"]
    with pytest.raises(ValueError, match="names no package it replaces"):
        audit_package_reissue_differences(json.dumps(first).encode(), _statement(first))


def test_a_replaced_envelope_that_is_not_an_audit_package_is_refused() -> None:
    with pytest.raises(AuditPackageError):
        audit_package_reissue_differences(b"{}", _statement(CASES[0]["reissued"]))


def test_a_package_a_rebuild_replaces_is_still_a_statement_that_names_nothing_newer() -> None:
    assert _statement(CASES[0]["replaced"]).predicate.replaces is None
