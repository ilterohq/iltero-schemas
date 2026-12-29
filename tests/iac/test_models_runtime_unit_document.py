"""What a runtime check's record says of its unit's applied identities document: no document, a document older than
the latest apply, the resources the server withheld, and the checks no document lets it make."""

from __future__ import annotations

import json
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.coverage import Coverage, stage_outcome
from iltero_schemas.models.common.coverage_gaps import (
    APPLIED_IDENTITIES_OLDER_THAN_THE_LATEST_APPLY,
    NO_APPLIED_IDENTITIES_FOR_THE_UNIT,
    UNIT_DOCUMENT_CLAUSES,
    UNIT_DOCUMENT_GAP_KINDS,
    WITHHELD_BY_THE_SERVER_OF_A_SELECTED_TYPE,
)
from iltero_schemas.models.common.evidence_status import REQUIRED_CHECKS_REASON
from iltero_schemas.models.iac.runtime_resolution_reading import runtime_resolution_problems
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.reader_files import reader_kept_files
from tests.conftest import VECTORS

NO_DOCUMENT = "iac/tracked_run_runtime_check_no_applied_identities"
NO_DOCUMENT_EMPTY = "iac/tracked_run_runtime_check_empty_reading_no_applied_identities"
OLDER = "iac/tracked_run_runtime_check_applied_identities_older_than_the_latest_apply"
WITHHELD_BESIDE_PASSING = "iac/tracked_run_runtime_check_withheld_beside_a_passing_resource"
LOCAL_NAMING_NO_SELECTED_CATEGORY = "iac/local_run_runtime_check_naming_no_selected_category"
GAP_NAMES = (NO_APPLIED_IDENTITIES_FOR_THE_UNIT, APPLIED_IDENTITIES_OLDER_THAN_THE_LATEST_APPLY)


def _document(name: str) -> dict[str, Any]:
    document: dict[str, Any] = json.loads((VECTORS / "records" / f"{name}.json").read_text(encoding="utf-8"))
    return document


def _gap_kinds(document: dict[str, Any]) -> list[str]:
    return [gap["kind"] for gap in document["stages"]["runtime"]["coverage"]["gaps"]]


def _evaluations(document: dict[str, Any]) -> set[tuple[str, str | None, str | None]]:
    """The outcomes the rows count, each as its status, reason and whether it is about a resource (a string) or not."""
    return {
        (outcome["status"], outcome["status_reason"], "a resource" if outcome["about_a_resource"] else None)
        for row in document["change"]["evaluations"]["checks"]
        for outcome in row["outcomes"]
    }


@pytest.mark.parametrize("name", [NO_DOCUMENT, NO_DOCUMENT_EMPTY])
def test_a_tracked_unit_served_no_document_lists_its_gap_and_evaluates_nothing(name: str) -> None:
    document = _document(name)
    car = CAR.model_validate(document)
    assert document["change"]["applied_identities"] == []
    assert NO_APPLIED_IDENTITIES_FOR_THE_UNIT in _gap_kinds(document)
    assert _evaluations(document) == {("not_evaluated", "subject_unresolved", None)}
    assert (car.verdict.value, car.verdict.reason) == ("incomplete", "not_evaluated")


def test_a_document_older_than_the_latest_apply_lists_its_gap() -> None:
    document = _document(OLDER)
    entry = document["change"]["applied_identities"][0]
    assert entry["later_apply_without_a_document"] is not None
    assert APPLIED_IDENTITIES_OLDER_THAN_THE_LATEST_APPLY in _gap_kinds(document)
    assert CAR.model_validate(document).verdict.value == "incomplete"


def test_a_withheld_resource_beside_a_passing_one_is_counted_and_the_passing_one_is_evaluated() -> None:
    document = _document(WITHHELD_BESIDE_PASSING)
    assert WITHHELD_BY_THE_SERVER_OF_A_SELECTED_TYPE in _gap_kinds(document)
    assert {status for status, _, _ in _evaluations(document)} >= {"pass"}
    assert CAR.model_validate(document).verdict.value == "incomplete"


def test_a_local_reading_with_findings_naming_no_selected_category_leaves_each_evaluation_unresolved() -> None:
    document = _document(LOCAL_NAMING_NO_SELECTED_CATEGORY)
    assert _evaluations(document) == {("not_evaluated", "subject_unresolved", None)}
    CAR.model_validate(document)


def test_every_gap_about_the_applied_identities_document_has_its_clause_in_the_missing_checks() -> None:
    assert set(UNIT_DOCUMENT_GAP_KINDS) == set(GAP_NAMES) == set(UNIT_DOCUMENT_CLAUSES)
    base = _document(NO_DOCUMENT)["stages"]["runtime"]["coverage"]
    for kind in GAP_NAMES:
        coverage = Coverage.model_validate({**base, "gaps": [{"kind": kind, "stage": None}]})
        reasons = {each.reason: each.detail for each in stage_outcome(coverage).evidence_status.reasons}
        assert UNIT_DOCUMENT_CLAUSES[kind] in reasons[REQUIRED_CHECKS_REASON]


def test_an_evaluation_that_could_not_be_made_is_not_taken_for_applying_to_nothing() -> None:
    coverage = _document(NO_DOCUMENT)["stages"]["runtime"]["coverage"]
    reasons = [each.reason for each in stage_outcome(Coverage.model_validate(coverage)).evidence_status.reasons]
    assert "no_resource_in_scope_for_any_check" not in reasons
    nothing = _document("iac/tracked_run_runtime_check_empty_reading_no_selected_type")["stages"]["runtime"]["coverage"]
    reasons = [each.reason for each in stage_outcome(Coverage.model_validate(nothing)).evidence_status.reasons]
    assert "no_resource_in_scope_for_any_check" in reasons


def test_a_plan_stage_listing_a_gap_about_the_applied_identities_document_is_refused() -> None:
    document = _document("iac/local_run")
    document["stages"]["plan"]["coverage"]["gaps"].append({"kind": NO_APPLIED_IDENTITIES_FOR_THE_UNIT, "stage": None})
    with pytest.raises(ValidationError, match="only a runtime stage lists a gap in the applied identities document"):
        CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def test_a_withheld_address_the_document_does_not_list_as_resolved_is_listed() -> None:
    document = _document(WITHHELD_BESIDE_PASSING)
    document["change"]["applied_identities"][0]["withheld_addresses"] = ["aws_db_instance.not_in_the_document"]
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    assert isinstance(car.change, IacRuntimeCheck)
    problems = runtime_resolution_problems(
        car, car.change, reader_kept_files(document, dict(kept_files_of(WITHHELD_BESIDE_PASSING)))
    )
    assert problems == [("change.applied_identities.0", "withholds an address its document does not list as resolved")]
