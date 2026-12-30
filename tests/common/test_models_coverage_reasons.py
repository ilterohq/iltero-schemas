"""Which reason a stage and a record give for evidence with gaps: one order of reasons, shared by both."""

from __future__ import annotations

from typing import Any

from iltero_schemas.models.common.coverage import Coverage, StageOutcome, stage_outcome
from iltero_schemas.models.common.evidence_status import (
    EVALUATOR_ERROR_REASON,
    EXCLUDED_IDENTITY_REASON,
    GAP_REASON_PRECEDENCE,
    NO_ASSERTION_REASON,
    NO_RESOURCE_CATEGORIES_REASON,
    NO_RESOURCE_REASON,
    NOT_IN_THE_READING_REASON,
    OPEN_CHECKS_REASON,
    OWN_CONDITION_REASON,
    PLAN_REASON,
    READ_BEFORE_THE_APPLIED_IDENTITIES_REASON,
    REQUIRED_CHECKS_REASON,
    SCANNER_RESULTS_REASON,
    STAGE_NOT_REPORTED_REASON,
    STATE_REASON,
    SUBSTITUTED_REASON,
    UNREVIEWED_SOURCE_REASON,
    VALUE_ONLY_A_SERVER_SUPPLIES_REASON,
)
from tests.common.test_models_coverage import DEPLOYED_STAGE, PLACEHOLDER, PLAN_STAGE, _outcome

PLAN_GAP = {"kind": "plan_incomplete", "value": False}
STATE_GAP = {"kind": "state_not_read"}


def _with_gaps(reason: str) -> StageOutcome:
    """The deployed stage, whose evidence has gaps for ``reason``."""
    status: dict[str, Any] = {"value": "has_gaps", "reasons": [{"reason": reason, "stage": None, "detail": "x"}]}
    return _outcome(DEPLOYED_STAGE, evidence_status=status)


def test_a_stage_and_a_record_share_one_order_of_reasons() -> None:
    assert GAP_REASON_PRECEDENCE == (
        EVALUATOR_ERROR_REASON,
        STATE_REASON,
        STAGE_NOT_REPORTED_REASON,
        REQUIRED_CHECKS_REASON,
        SCANNER_RESULTS_REASON,
        OPEN_CHECKS_REASON,
        OWN_CONDITION_REASON,
        PLAN_REASON,
        SUBSTITUTED_REASON,
        EXCLUDED_IDENTITY_REASON,
        NO_RESOURCE_CATEGORIES_REASON,
        UNREVIEWED_SOURCE_REASON,
        NOT_IN_THE_READING_REASON,
        READ_BEFORE_THE_APPLIED_IDENTITIES_REASON,
        VALUE_ONLY_A_SERVER_SUPPLIES_REASON,
        NO_RESOURCE_REASON,
        NO_ASSERTION_REASON,
    )


def test_a_stage_lists_every_reason_that_holds_in_that_order() -> None:
    coverage = PLAN_STAGE["coverage"]
    # One check not evaluated, a required check not made, beside the stage's other results.
    not_made = {**coverage["status_counts"]}
    moved = next(status for status, count in not_made.items() if count)
    not_made[moved], not_made["not_evaluated"] = not_made[moved] - 1, not_made["not_evaluated"] + 1
    # And one evaluator error.
    counts = {**not_made}
    moved = next(status for status, count in counts.items() if count and status != "not_evaluated")
    counts[moved], counts["error"] = counts[moved] - 1, counts["error"] + 1
    every = {"gaps": [PLAN_GAP, STATE_GAP], "substituted_inputs": [PLACEHOLDER], "status_counts": counts}
    reasons = stage_outcome(Coverage.model_validate({**coverage, **every})).evidence_status.reasons
    # A stage lists every reason that holds for it, in that order. A stage never leaves a postponed check open, and
    # never misses a stage: only a record does.
    assert [gap.reason for gap in reasons] == [
        EVALUATOR_ERROR_REASON,
        STATE_REASON,
        REQUIRED_CHECKS_REASON,
        PLAN_REASON,
        SUBSTITUTED_REASON,
    ]
    assert all(gap.stage is None for gap in reasons)


def test_resources_a_tracked_change_bound_that_the_reading_did_not_name_are_a_reason_of_the_evidence() -> None:
    coverage = PLAN_STAGE["coverage"]
    gap = {"kind": "not_in_the_reading", "count": 2, "stage": None}
    reasons = stage_outcome(Coverage.model_validate({**coverage, "gaps": [gap]})).evidence_status.reasons
    found = [each for each in reasons if each.reason == NOT_IN_THE_READING_REASON]
    assert [(each.stage, each.detail) for each in found] == [
        (None, "2 resources a tracked change bound in the unit are not among those the reading named")
    ]
    one = stage_outcome(Coverage.model_validate({**coverage, "gaps": [{**gap, "count": 1}]})).evidence_status.reasons
    assert any(each.detail.startswith("1 resource a tracked change bound in the unit is not") for each in one)
    clean = stage_outcome(Coverage.model_validate(coverage)).evidence_status.reasons
    assert NOT_IN_THE_READING_REASON not in [each.reason for each in clean]


def test_a_reading_made_before_the_applied_identities_document_is_a_reason_of_its_own() -> None:
    gap = {"kind": "read_before_the_applied_identities", "count": 2, "stage": None}
    reasons = stage_outcome(Coverage.model_validate({**PLAN_STAGE["coverage"], "gaps": [gap]})).evidence_status.reasons
    found = [each for each in reasons if each.reason == READ_BEFORE_THE_APPLIED_IDENTITIES_REASON]
    assert len(found) == 1 and "2 resources it binds could not be compared with it" in found[0].detail
    assert NOT_IN_THE_READING_REASON not in [each.reason for each in reasons]


NOT_NAMED_OF_A_TYPE = {"kind": "not_in_the_reading_of_a_selected_type", "count": 1, "stage": None}
READ_BEFORE_OF_A_TYPE = {"kind": "read_before_the_applied_identities_of_a_selected_type", "count": 2, "stage": None}
WITHOUT_AN_IDENTIFIER_OF_A_TYPE = {"kind": "without_a_cloud_identifier_of_a_selected_type", "count": 1, "stage": None}


def _passing() -> dict[str, int]:
    """The plan stage's status counts with every failed check counted as passed."""
    counts = {**PLAN_STAGE["coverage"]["status_counts"]}
    counts["pass"] += counts["fail"]
    counts["fail"] = 0
    return counts


def _gaps(*gaps: dict[str, Any], **changes: Any) -> StageOutcome:
    counts = changes.pop("status_counts", _passing())
    return stage_outcome(
        Coverage.model_validate({**PLAN_STAGE["coverage"], "gaps": list(gaps), "status_counts": counts, **changes})
    )


def _details(outcome: StageOutcome, reason: str) -> list[str]:
    return [each.detail for each in outcome.evidence_status.reasons if each.reason == reason]


def test_a_resource_of_a_selected_type_not_in_the_reading_makes_the_stage_incomplete() -> None:
    outcome = _gaps(NOT_NAMED_OF_A_TYPE)
    assert (outcome.verdict.value, outcome.verdict.reason) == ("incomplete", "not_evaluated")
    assert _details(outcome, REQUIRED_CHECKS_REASON) == [
        "1 resource of a type an assertion of the stage selects was not checked: 1 not named by the reading, 0 bound "
        "after the reading was made, 0 without a cloud identifier, 0 withheld by the server because "
        "another stack, environment or unit claims them"
    ]


def test_a_resource_of_a_selected_type_read_before_the_applied_identities_makes_the_stage_incomplete() -> None:
    outcome = _gaps(READ_BEFORE_OF_A_TYPE)
    assert outcome.verdict.value == "incomplete"
    assert _details(outcome, REQUIRED_CHECKS_REASON) == [
        "2 resources of a type an assertion of the stage selects were not checked: 0 not named by the reading, 2 bound "
        "after the reading was made, 0 without a cloud identifier, 0 withheld by the server because "
        "another stack, environment or unit claims them"
    ]


def test_a_resource_of_a_selected_type_without_a_cloud_identifier_makes_the_stage_incomplete() -> None:
    outcome = _gaps(WITHOUT_AN_IDENTIFIER_OF_A_TYPE)
    assert outcome.verdict.value == "incomplete"
    assert (
        "0 bound after the reading was made, 1 without a cloud identifier, 0 withheld by the server because "
        "another stack, environment or unit claims them" in _details(outcome, REQUIRED_CHECKS_REASON)[0]
    )


def test_resources_of_other_types_leave_the_verdict_alone() -> None:
    twins = [
        {"kind": "not_in_the_reading", "count": 3, "stage": None},
        {"kind": "read_before_the_applied_identities", "count": 2, "stage": None},
    ]
    assert _gaps(*twins).verdict.value == _gaps().verdict.value
    assert _details(_gaps(*twins), REQUIRED_CHECKS_REASON) == _details(_gaps(), REQUIRED_CHECKS_REASON)


def test_a_failure_comes_first_and_the_unseen_detail_stays() -> None:
    failed = _passing()
    moved = next(status for status, count in failed.items() if count and status != "fail")
    failed[moved], failed["fail"] = failed[moved] - 1, failed["fail"] + 1
    outcome = _gaps(NOT_NAMED_OF_A_TYPE, status_counts=failed)
    assert outcome.verdict.value == "not_met"
    assert (
        "1 resource of a type an assertion of the stage selects was not checked"
        in _details(outcome, REQUIRED_CHECKS_REASON)[0]
    )


def test_the_unseen_clause_joins_an_earlier_detail() -> None:
    counts = _passing()
    moved = next(status for status, count in counts.items() if count and status != "not_evaluated")
    counts[moved], counts["not_evaluated"] = counts[moved] - 1, counts["not_evaluated"] + 1
    detail = _details(_gaps(NOT_NAMED_OF_A_TYPE, status_counts=counts), REQUIRED_CHECKS_REASON)[0]
    assert (
        detail.startswith("1 of ")
        and " required checks were not evaluated; 1 resource of a type an assertion" in detail
    )


def test_the_twin_reasons_count_selected_resources_too() -> None:
    outcome = _gaps(
        {"kind": "not_in_the_reading", "count": 1, "stage": None},
        NOT_NAMED_OF_A_TYPE,
        {"kind": "read_before_the_applied_identities", "count": 1, "stage": None},
        READ_BEFORE_OF_A_TYPE,
    )
    assert _details(outcome, NOT_IN_THE_READING_REASON) == [
        "2 resources a tracked change bound in the unit are not among those the reading named"
    ]
    assert (
        "3 resources it binds could not be compared with it"
        in _details(outcome, READ_BEFORE_THE_APPLIED_IDENTITIES_REASON)[0]
    )
