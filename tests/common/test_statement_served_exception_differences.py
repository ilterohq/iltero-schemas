"""A run statement whose settings refuse an exception approved by the run's starter differs from a record whose stage
kept a copy of its served exceptions that holds one, whether or not the record relies on it."""

from __future__ import annotations

import dataclasses
import json
from typing import Any

import pytest

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.statement import RecordComparison
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.vector_run_statement_cases import case_kept_files, case_record
from tests.statements import IMAGE_DEPLOY, Edit, compare_with_statement

EXCEPTED = "iac/tracked_run_every_failure_excepted.json"
DIFFERENCE = "exception_the_settings_refuse_served"
# The copy's five exceptions are all approved by one Iltero user (``ServedExceptionsSpec``).
APPROVERS = {f"/spec/exceptions/{each}/approver_and_run_starter" for each in range(5)}


def _case(approver: str | None) -> dict[str, Any]:
    case: dict[str, Any] = {"record": EXCEPTED}
    if approver is not None:
        case["served_exceptions_set"] = dict.fromkeys(APPROVERS, approver)
    return case


def _statement_of(setting: str, car: CAR, stage: Stage = Stage.PLAN) -> Edit:
    """An edit that gives the settings ``setting`` and signs the copy of served exceptions of ``car``'s plan stage."""
    used = car.stages[stage].served_exceptions
    assert used is not None

    def edit(_subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        predicate["settings"]["exceptions_approved_by_the_run_starter"] = setting
        for signed in predicate["units"][0]["stages"]:
            if signed["stage"] == stage.value:
                signed["served_parts"]["served_exceptions"] = used.digest

    return edit


def _reasons(found: RecordComparison) -> list[str]:
    """The differences found but that the changed record is not the one the statement lists."""
    return [difference.reason for difference in found.differences if difference.reason != "record_not_listed"]


def _found(approver: str | None, setting: str) -> list[str]:
    case = _case(approver)
    car = case_record(case)
    return _reasons(compare_with_statement(_statement_of(setting, car), EXCEPTED, car, files=case_kept_files(case)))


@pytest.mark.parametrize("approver", ["same_user", "could_not_tell"])
def test_refused_settings_differ_from_a_copy_that_holds_an_approver_who_is_or_may_be_the_run_starter(
    approver: str,
) -> None:
    assert _found(approver, "refused") == [DIFFERENCE]


def test_refused_settings_do_not_differ_from_a_copy_whose_approvers_are_not_the_run_starter() -> None:
    assert _found(None, "refused") == []
    assert _found("different_users", "refused") == []


@pytest.mark.parametrize("approver", ["same_user", "could_not_tell", "different_users"])
def test_recorded_settings_do_not_differ_from_any_approver(approver: str) -> None:
    assert _found(approver, "recorded") == []


def test_the_difference_names_the_stage_and_is_found_for_an_exception_the_record_relies_on() -> None:
    case = _case("same_user")
    car = case_record(case)
    found = compare_with_statement(_statement_of("refused", car), EXCEPTED, car, files=case_kept_files(case))
    (difference,) = [each for each in found.differences if each.reason == DIFFERENCE]
    assert difference.problem.endswith("but the plan stage's kept copy of its served exceptions holds one")
    # Every exception of the copy is approved by the one user, so the record relies on exceptions of that approver.
    assert any(stage.served_exceptions and stage.served_exceptions.excepted_failures for stage in car.stages.values())


def test_a_copy_that_does_not_hold_is_no_difference_here() -> None:
    case = _case("same_user")
    car: CAR = case_record(case)
    files = case_kept_files(case)
    gone = dataclasses.replace(files, served_exceptions={})
    found = compare_with_statement(_statement_of("refused", car), EXCEPTED, car, files=gone)
    assert _reasons(found) == []


def test_the_difference_is_found_for_an_exception_the_record_does_not_rely_on() -> None:
    # An image deploy's pre-deploy stage kept a copy with no exception; the case gives it one, relied on by no failure.
    exception = json.loads((VECTORS / "served_exceptions" / "pre_deploy.json").read_text(encoding="utf-8"))["spec"][
        "exceptions"
    ][0]
    case = {
        "record": IMAGE_DEPLOY,
        "served_exceptions_set": {"/spec/exceptions": [{**exception, "approver_and_run_starter": "same_user"}]},
    }
    car = case_record(case)
    stage = car.stages[Stage.PRE_DEPLOY]
    assert stage.served_exceptions is not None and stage.served_exceptions.excepted_failures == []
    found = compare_with_statement(
        _statement_of("refused", car, Stage.PRE_DEPLOY), IMAGE_DEPLOY, car, files=case_kept_files(case)
    )
    assert DIFFERENCE in _reasons(found)
