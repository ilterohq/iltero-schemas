"""A local run's plan stage may be met with a shipped check open that only a server could decide."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.assertions.built_in import SHIPPED_ASSERTIONS
from iltero_schemas.assertions.paths import BUILT_FROM_RUN_COMMIT_ID, SIGNED_FOR_RUN_ID
from iltero_schemas.ast.nodes import All, Predicate
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.checks_only_a_server_decides import (
    _NEEDS_A_SERVER,
    count_values_only_a_server_supplies,
    miscounted_values_only_a_server_supplies,
    value_only_a_server_supplies,
)
from iltero_schemas.models.common.coverage import Coverage, stage_outcome, undecided_count
from iltero_schemas.models.common.coverage_gaps import VALUE_ONLY_A_SERVER_SUPPLIES, count_of
from iltero_schemas.models.common.evidence_status import VALUE_ONLY_A_SERVER_SUPPLIES_REASON
from iltero_schemas.models.common.verdicts import Evaluated
from iltero_schemas.vectors import VECTORS

VECTOR = json.loads((VECTORS / "values_only_a_server_supplies" / "cases.json").read_text(encoding="utf-8"))
CASES = VECTOR["checks"]
SCANNED = "image/local_run_build_scanned.json"
INSTANCE_CLASS_ID = "ILT.IAC.RESOURCE.AWS.RDS.PRODUCTION_INSTANCE_CLASS"
GAP = {"kind": VALUE_ONLY_A_SERVER_SUPPLIES, "count": 1}


def _sample(name: str = SCANNED) -> dict[str, Any]:
    document: dict[str, Any] = json.loads((VECTORS / "records" / name).read_text(encoding="utf-8"))
    return document


def _coverage(*, gaps: list[dict[str, Any]], **counts: int) -> Coverage:
    """The plan stage's coverage of a clean local build, with the given gaps and status counts."""
    coverage = copy.deepcopy(_sample()["stages"]["plan"]["coverage"])
    coverage["status_counts"] = {**dict.fromkeys(coverage["status_counts"], 0), **counts}
    coverage["evaluator_status_counts"] = {"opa": coverage["status_counts"]}
    coverage["evaluations"] = sum(counts.values())
    coverage["gaps"] = gaps
    return Coverage.model_validate(coverage)


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_each_conformance_case_gives_its_answer(case: dict[str, Any]) -> None:
    found = value_only_a_server_supplies(
        [Evaluated(**each) for each in case["evaluations"]],
        opened_by=case["opened_by"],
        stage=Stage(case["stage"]),
        assertion_id=case["assertion_id"],
        policy_observations=case["policy_observations"],
        assertion_source=case["assertion_source"],
        scanner_requirements=tuple(frozenset(group["any_of"]) for group in case["scanner_requirements"]),
    )
    assert found is case["value_only_a_server_supplies"]


def test_only_the_shipped_check_in_a_local_run_at_plan_is_such_a_check() -> None:
    held = [case["name"] for case in CASES if case["value_only_a_server_supplies"]]
    assert held == [
        "a_shipped_assertion_in_a_local_run_at_plan",
        "a_database_of_a_class_allowed_in_production",
        "a_build_that_names_no_commit",
        "the_servers_value_is_what_the_comparison_expects",
        "a_scanner_passes_the_check",
    ]


def test_a_clean_local_build_is_met_and_its_evidence_has_gaps_for_the_open_check() -> None:
    plan = CAR.model_validate(_sample()).stages[Stage.PLAN]
    assert plan.coverage.status_counts["unknown"] == 1
    assert count_of(plan.coverage.gaps, VALUE_ONLY_A_SERVER_SUPPLIES) == 1
    assert (plan.verdict.value, plan.evidence_status.value) == ("met", "has_gaps")
    assert [(gap.reason, gap.detail) for gap in plan.evidence_status.reasons] == [
        (
            VALUE_ONLY_A_SERVER_SUPPLIES_REASON,
            "1 check needs a value only a server supplies, and no server opened this run, so it was not decided",
        )
    ]


def test_a_build_that_names_no_commit_gives_the_reason_a_local_run_always_gives() -> None:
    assert _sample()["change"]["build_commit"] is None
    record = CAR.model_validate(_sample())
    event = next(event for event in record.listed_events if event.assertion.id == BUILT_FROM_RUN_COMMIT_ID)
    assert (event.evaluation.status, event.evaluation.status_reason) == ("unknown", "not_supplied_by_the_server")


def test_several_such_checks_are_named_in_the_plural() -> None:
    outcome = stage_outcome(_coverage(gaps=[{**GAP, "count": 2}], **{"pass": 1, "unknown": 2}))
    assert outcome.verdict.value == "met"
    assert outcome.evidence_status.reasons[0].detail == (
        "2 checks need a value only a server supplies, and no server opened this run, so they were not decided"
    )


def test_a_stage_where_no_check_passed_stays_undecided() -> None:
    coverage = _coverage(gaps=[GAP], unknown=1, not_applicable=3)
    assert undecided_count(coverage) == 1
    assert stage_outcome(coverage).verdict.value == "undecided"


def test_another_unknown_check_keeps_the_stage_undecided() -> None:
    coverage = _coverage(gaps=[GAP], **{"pass": 3, "unknown": 2})
    assert undecided_count(coverage) == 1
    assert stage_outcome(coverage).verdict.value == "undecided"


def test_a_postponed_check_beside_an_open_one_is_subtracted_once_each() -> None:
    postponed = {"kind": "checked_after_deployment", "count": 1}
    coverage = _coverage(gaps=[GAP, postponed], **{"pass": 1, "unknown": 2})
    assert undecided_count(coverage) == 0
    assert stage_outcome(coverage).verdict.value == "met"


def test_the_two_counts_together_never_exceed_the_unknown_checks() -> None:
    postponed = {"kind": "checked_after_deployment", "count": 1}
    with pytest.raises(ValidationError, match="together than it left unknown"):
        _coverage(gaps=[GAP, postponed], **{"pass": 1, "unknown": 1})


def test_a_failed_check_still_makes_the_stage_not_met() -> None:
    outcome = stage_outcome(_coverage(gaps=[GAP], **{"pass": 1, "fail": 1, "unknown": 1}))
    assert outcome.verdict.value == "not_met"


def test_an_evaluator_error_still_makes_the_stage_incomplete() -> None:
    outcome = stage_outcome(_coverage(gaps=[GAP], **{"pass": 1, "error": 1, "unknown": 1}))
    assert outcome.verdict.value == "incomplete"


@pytest.mark.parametrize("count", [0, 2])
def test_a_record_that_counts_another_number_is_an_integrity_problem(count: int) -> None:
    document = _sample()
    document["stages"]["plan"]["coverage"]["gaps"] = [{**GAP, "count": count}] if count else []
    if count:
        counts = document["stages"]["plan"]["coverage"]["status_counts"]
        counts["unknown"], counts["pass"] = 2, counts["pass"] - 1
    record = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    problems = miscounted_values_only_a_server_supplies(record)
    assert [where for where, _what in problems] == ["stages.plan.coverage"]
    assert miscounted_values_only_a_server_supplies(CAR.model_validate(_sample())) == []


def test_a_run_the_server_opened_never_counts_such_a_check() -> None:
    document = _sample("image/tracked_run_build_naming_no_commit.json")
    coverage = document["stages"]["plan"]["coverage"]
    coverage["gaps"] = [GAP, *coverage["gaps"]]
    with pytest.raises(ValidationError, match="only the plan stage of a run the tool opened counts checks as"):
        CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def test_a_later_stage_of_a_local_run_never_counts_such_a_check() -> None:
    document = _sample("image/local_run_deploy_rolled_out.json")
    coverage = document["stages"]["pre_deploy"]["coverage"]
    coverage["gaps"] = [GAP, *coverage["gaps"]]
    with pytest.raises(ValidationError, match="only the plan stage of a run the tool opened counts checks as"):
        CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def test_a_stage_counts_each_check_once_whatever_evaluators_gave_it() -> None:
    record = CAR.model_validate(_sample())
    commit_check = next(event for event in record.listed_events if event.assertion.id == BUILT_FROM_RUN_COMMIT_ID)
    evaluator = commit_check.provenance.evaluator
    assert evaluator is not None
    provenance = commit_check.provenance.model_copy(
        update={"evaluator": evaluator.model_copy(update={"engine": "checkov"})}
    )
    by_another = commit_check.model_copy(update={"provenance": provenance})
    assert (commit_check.engine, by_another.engine) == ("opa", "checkov")
    assert (
        count_values_only_a_server_supplies(
            [commit_check, by_another], opened_by="local", stage=Stage.PLAN, scanner_requirements=()
        )
        == 1
    )


def test_a_shipped_check_that_needs_no_value_from_a_server_is_not_counted_whatever_reason_it_states() -> None:
    record = CAR.model_validate(_sample())
    other = next(event for event in record.listed_events if event.assertion.id != BUILT_FROM_RUN_COMMIT_ID)
    evaluation = other.evaluation.model_copy(
        update={"status": "unknown", "status_reason": "not_supplied_by_the_server"}
    )
    stated = other.model_copy(update={"evaluation": evaluation})
    assert (
        count_values_only_a_server_supplies([stated], opened_by="local", stage=Stage.PLAN, scanner_requirements=()) == 0
    )


def test_a_database_of_a_class_not_allowed_in_production_keeps_a_local_run_from_being_counted_as_harmless() -> None:
    """A check that can never pass is no check waiting for a server: it counts only for an allowed instance class."""
    record = CAR.model_validate(_sample("iac/local_run_on_placeholders.json"))
    event = next(each for each in record.listed_events if each.assertion.id == INSTANCE_CLASS_ID)
    assert (event.evaluation.status, event.evaluation.status_reason) == ("unknown", "not_supplied_by_the_server")
    assert record.stages[Stage.PLAN].verdict.value == "undecided"

    def counted(observations: dict[str, Any] | None) -> int:
        evaluation = event.evaluation.model_copy(update={"observations": observations})
        changed = event.model_copy(update={"evaluation": evaluation})
        return count_values_only_a_server_supplies(
            [changed], opened_by="local", stage=Stage.PLAN, scanner_requirements=()
        )

    observations = copy.deepcopy(event.evaluation.observations)
    assert observations is not None
    assert counted(observations) == 0
    (condition,) = [each for each in observations["predicates"] if each["clause"] == "assert"]
    condition.update(actual="db.m6g.large", status="true")
    assert counted(observations) == 1
    # A class that is hidden, absent or known only after the deployment: its comparison reads no value of the server.
    condition.update(actual=None, status="unknown")
    assert counted(observations) == 0
    assert counted(None) == 0


def test_the_shipped_plan_checks_that_need_a_server_use_no_condition_the_rule_cannot_judge() -> None:
    """The rule reads each comparison on its own, which is right for one comparison or an ``all`` of them. A new shipped
    assertion with a ``not`` or an ``any`` needs the rule to read the result of the whole condition first."""
    needing = {
        name: SHIPPED_ASSERTIONS[name].assertion
        for name in _NEEDS_A_SERVER
        if SHIPPED_ASSERTIONS[name].assertion.stages == (Stage.PLAN,)
    }
    assert set(needing) == {BUILT_FROM_RUN_COMMIT_ID, SIGNED_FOR_RUN_ID, INSTANCE_CLASS_ID}
    for assertion in needing.values():
        condition = assertion.assert_
        assert all(
            isinstance(each, Predicate) for each in (condition.args if isinstance(condition, All) else [condition])
        )
