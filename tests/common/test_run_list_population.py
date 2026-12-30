"""The runs of an audit package are the runs the run lists of its period list, both ways, and what could not be checked
is said."""

from __future__ import annotations

import dataclasses
import json
from typing import Any

import pytest

from iltero_schemas.audit_package import ReadAuditPackage
from iltero_schemas.run_list import (
    MONTH_NOT_CHECKED_REASONS,
    POPULATION_PROBLEMS,
    MonthNotChecked,
    RunsOpenAfterThePeriod,
    RunWithoutStatement,
    package_population,
)
from iltero_schemas.vectors.audit_package_run_inputs import sample_package_statement
from tests.conftest import VECTORS
from tests.run_lists import changed, compared, head, population_of, predicate, verified, verified_package

CASES: list[dict[str, Any]] = json.loads((VECTORS / "audit_packages_with_run_lists" / "cases.json").read_bytes())
BY_NAME = {case["name"]: case for case in CASES}
OCTOBER = "2026-10-01T00:00:00Z"
NOVEMBER = "2026-11-01T00:00:00Z"
SPANNING_ID = "5e2d9b51-6c83-4fa7-b104-a2d8e3f59c26"
UNDECIDED_ID = "9b50ce84-9fb6-4cda-a437-d50b16c82f59"
STAGING_ID = "bd72e0a6-b1d8-4efa-c659-f72d38ea4b71"
BUILD_ID = "ce83f1b7-c2e9-4f0b-d76a-083e49fb5c82"


def _codes(name: str) -> list[str]:
    return [problem.reason for problem in population_of(BY_NAME[name]).problems]


def test_a_package_of_one_month_with_its_run_list_holds() -> None:
    population = population_of(BY_NAME["package_of_one_month_with_its_run_list"])
    assert (population.problems, population.notes) == ([], [])
    assert population.months_checked == [OCTOBER]
    assert population.months_not_checked == []


def test_runs_without_a_statement_are_given_with_their_reasons() -> None:
    population = population_of(BY_NAME["package_of_one_month_with_its_run_list"])
    assert population.runs_without_a_statement == [
        RunWithoutStatement(SPANNING_ID, "2026-10-05T15:00:00Z", "signing_failed"),
        RunWithoutStatement(UNDECIDED_ID, "2026-10-31T23:00:00Z", "statement_not_decided_at_the_cut"),
        RunWithoutStatement(STAGING_ID, "2026-10-12T10:00:00Z", "integrity_check_failed"),
        RunWithoutStatement(BUILD_ID, "2026-10-14T09:30:00Z", "contract_cannot_state_the_run"),
    ]


def test_runs_open_after_period_counted() -> None:
    population = population_of(BY_NAME["package_of_one_month_with_its_run_list"])
    assert population.runs_open_after_the_period == RunsOpenAfterThePeriod("2026-10", 1)


def test_the_runs_open_after_the_period_are_not_given_when_the_last_month_was_not_checked() -> None:
    case = BY_NAME["package_of_two_months_with_one_run_list"]
    assert population_of(case).runs_open_after_the_period is None


def test_a_listed_run_the_package_does_not_hold_is_found() -> None:
    assert _codes("package_without_a_run_the_run_list_lists_as_ended_with_a_statement") == ["listed_run_not_packaged"]


def test_a_packaged_run_the_run_list_does_not_list_is_found_once() -> None:
    assert _codes("package_with_a_run_the_run_list_does_not_list") == ["packaged_run_not_listed"]


def test_month_without_list_not_checked() -> None:
    population = population_of(BY_NAME["package_of_two_months_with_one_run_list"])
    assert population.months_checked == [OCTOBER]
    assert population.months_not_checked == [
        MonthNotChecked(NOVEMBER, "no_run_list_held"),
    ]
    assert population.problems == []


def test_too_many_runs_month_not_checked() -> None:
    population = population_of(BY_NAME["package_of_two_months_with_a_run_list_of_a_month_with_too_many_runs"])
    assert population.months_not_checked == [MonthNotChecked(NOVEMBER, "too_many_runs_to_list")]
    assert population.months_checked == [OCTOBER]
    assert population.problems == []


def test_a_refused_run_list_file_is_a_problem_and_its_month_is_not_checked() -> None:
    population = population_of(BY_NAME["package_with_a_refused_run_list_file"])
    assert [problem.reason for problem in population.problems] == ["run_list_file_refused"]
    assert "payload_not_a_run_list" not in population.problems[0].problem
    assert population.months_not_checked == [MonthNotChecked(OCTOBER, "no_run_list_held")]


def test_a_run_list_in_the_file_of_another_month_is_a_problem() -> None:
    assert _codes("package_with_a_run_list_in_the_file_of_another_month") == ["run_list_not_its_month"]


def test_a_run_list_of_another_organization_is_a_problem_and_is_not_used() -> None:
    population = population_of(BY_NAME["package_with_a_run_list_of_another_organization"])
    assert [problem.reason for problem in population.problems] == ["run_list_of_another_organization"]
    assert population.months_checked == []


def test_a_run_list_the_reader_holds_and_the_package_leaves_out_is_a_problem() -> None:
    population = population_of(BY_NAME["package_leaving_out_a_run_list_the_reader_holds"])
    assert [(problem.reason, problem.problem) for problem in population.problems] == [
        (
            "run_list_left_out_of_package",
            "the run list for 2026-10, issued at 2026-11-03T01:00:00Z before the package, is not in the package",
        )
    ]
    assert population.months_checked == [OCTOBER]


def test_two_run_lists_of_one_month_with_different_content_are_a_problem() -> None:
    assert _codes("package_and_a_given_run_list_with_different_content") == ["two_run_lists_for_one_month"]


@pytest.mark.parametrize("name", sorted(BY_NAME))
def test_each_case_gives_what_it_records(name: str) -> None:
    case = BY_NAME[name]
    population = population_of(case)
    assert [problem.reason for problem in population.problems] == case["problems"]
    assert [note.reason for note in population.notes] == case["notes"]
    assert population.months_checked == case["months_checked"]
    assert [{"month": each.month, "reason": each.reason} for each in population.months_not_checked] == case[
        "months_not_checked"
    ]
    assert {each.reason for each in population.months_not_checked} <= MONTH_NOT_CHECKED_REASONS


def test_every_population_problem_is_given_by_a_case() -> None:
    given = {code for case in CASES for code in case["problems"]}
    assert POPULATION_PROBLEMS <= given


def test_a_run_list_in_the_package_issued_after_the_package_is_a_problem_and_is_still_used() -> None:
    case = BY_NAME["package_holding_a_run_list_issued_after_it"]
    population = population_of(case)
    assert [problem.reason for problem in population.problems] == ["run_list_issued_after_the_package"]
    assert population.months_checked == [OCTOBER]
    assert [problem.problem for problem in population.problems] == [
        "the run list for 2026-10 says it was issued at 2026-11-03T01:00:00Z, after the package, which says it was "
        "issued at 2026-11-02T00:00:00Z"
    ]


def test_a_run_list_given_beside_a_package_issued_before_it_is_used_and_is_no_problem() -> None:
    package = ReadAuditPackage(sample_package_statement())
    given = verified(changed("2026-10"))
    assert given.statement.predicate.issued_at > package.statement.predicate.issued_at
    population = package_population(package, [], {}, {}, [given])
    assert "run_list_issued_after_the_package" not in [problem.reason for problem in population.problems]
    assert population.months_checked == [OCTOBER]


def test_a_run_list_given_of_another_organization_is_a_problem_and_is_not_used() -> None:
    population = population_of(BY_NAME["package_and_a_given_run_list_of_another_organization"])
    assert [(each.reason, each.problem) for each in population.problems] == [
        (
            "run_list_of_another_organization",
            "the run list for 2026-10 is of another organization than the one the run lists are checked for",
        )
    ]
    assert population.months_checked == []
    assert population.months_not_checked == [MonthNotChecked(OCTOBER, "no_run_list_held")]


def test_a_package_inside_one_month_checks_that_month_and_counts_the_runs_open_after_its_end() -> None:
    population = population_of(BY_NAME["package_of_ten_days_inside_a_month"])
    assert population.problems == []
    assert population.months_checked == [OCTOBER]
    assert population.runs_open_after_the_period == RunsOpenAfterThePeriod("2026-10", 1)
    assert [each.run_id for each in population.runs_without_a_statement] == [STAGING_ID, BUILD_ID]


def test_a_package_period_ending_at_a_month_start_however_it_is_spelled_does_not_cover_the_next_month() -> None:
    package, runs = verified_package(BY_NAME["package_of_one_month_with_its_run_list"])
    ended = package.statement.predicate.model_copy(update={"period_end": "2026-11-01T00:00:00.000Z"})
    verified_package_statement = dataclasses.replace(
        package.verified, statement=package.statement.model_copy(update={"predicate": ended})
    )
    spelled = ReadAuditPackage(verified_package_statement)
    population = package_population(spelled, runs, {}, {"run-lists/2026-10.json": verified(changed("2026-10"))})
    assert (population.months_checked, population.months_not_checked) == ([OCTOBER], [])


def test_the_run_lists_compared_with_their_re_issues_are_given_to_the_chain_check() -> None:
    package, runs = verified_package(BY_NAME["package_of_one_month_with_its_run_list"])
    original = changed("2026-10")
    replaces = {
        "digest": verified(original).digest,
        "key_id": "dev-server-signing-key",
        "reason": "signing_key_revoked",
    }
    reissue = changed("2026-10", predicate(replaces=replaces, issued_at="2027-01-12T00:00:00Z"), head(3500))
    population = package_population(
        package,
        runs,
        {},
        {"run-lists/2026-10.json": verified(reissue, "dev-server-signing-key-successor")},
        compared_lists=[compared(original)],
    )
    assert "reissued_run_list_differs" in [problem.reason for problem in population.problems]


def test_listed_ended_runs_are_the_checked_months_runs_ended_in_the_period() -> None:
    population = population_of(BY_NAME["package_of_one_month_with_its_run_list"])
    assert [run.run_id for run in population.listed_ended_runs] == sorted(
        run.run_id for run in population.listed_ended_runs
    )
    assert len(population.listed_ended_runs) == 5
    assert all(run.end is not None for run in population.listed_ended_runs)
    # The run that was still open after the period is not one of them.
    assert population.runs_open_after_the_period is not None and population.runs_open_after_the_period.count == 1
    assert {run.run_id for run in population.listed_ended_runs} >= {
        run.run_id for run in population.runs_without_a_statement
    }


def test_listed_ended_runs_leave_out_the_runs_that_ended_outside_the_period() -> None:
    population = population_of(BY_NAME["package_of_ten_days_inside_a_month"])
    assert [run.run_id for run in population.listed_ended_runs] == sorted([STAGING_ID, BUILD_ID])


def test_listed_ended_runs_are_empty_when_no_month_was_checked() -> None:
    population = population_of(BY_NAME["package_with_a_refused_run_list_file"])
    assert population.months_checked == [] and population.listed_ended_runs == ()
