"""The facts of a period report: counts, exceptions used, and every gap named."""

from __future__ import annotations

import json
from dataclasses import replace
from typing import Any

import pytest

from iltero_schemas.audit_package import (
    PERIOD_REPORT_DISCLAIMERS,
    PERIOD_REPORT_GAPS,
    RecordCount,
    period_report_facts,
    period_report_facts_json,
    population_rows,
)
from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.display import DISPLAY_WORDS
from iltero_schemas.run_list import PackagePopulation, RunListProblem
from iltero_schemas.vectors.audit_package_population_inputs import PERIOD_REPORT_VECTORS, case_period_report
from iltero_schemas.vectors.audit_package_run_inputs import package_listing
from tests.common.population_inputs import inputs
from tests.server_runs import verify_es256

SAMPLE = "the_sample_package_with_its_cited_files_given"
NO_FILES = "the_sample_package_with_no_cited_file_given"
RUN_LISTS = "runs_a_run_list_lists_with_no_run_statement_and_with_one_that_is_not_in_the_package"
NOT_LISTED = "a_run_the_run_list_does_not_list"
NOT_HELD_MONTH = "a_month_whose_run_list_is_not_held"
NO_STATEMENT = "two_runs_with_no_run_statement"
DEPLOYED = "a_deployed_run"
CASES: list[dict[str, Any]] = json.loads((PERIOD_REPORT_VECTORS / "cases.json").read_text(encoding="utf-8"))


def _facts(name: str) -> Any:
    found = inputs(name)
    return period_report_facts(found.package, found.runs, found.population)


def _json(name: str) -> dict[str, Any]:
    found = inputs(name)
    document: dict[str, Any] = json.loads(
        period_report_facts_json(period_report_facts(found.package, found.runs, found.population))
    )
    return document


REFUSED = "a_run_statement_the_reader_refuses"
UNREAD = "a_record_that_cannot_be_read"
UNFINISHED = "a_record_whose_check_could_not_be_finished"
FAILED = "a_record_that_fails_its_integrity_check_with_its_cited_files_held"
FAILED_NO_FILES = "a_record_that_fails_its_integrity_check_with_its_cited_files_not_held"
FAILED_IN_A_BAD_RUN = "a_record_that_fails_its_integrity_check_in_a_run_with_another_problem"
GOOD_BESIDE_BAD = "a_run_that_holds_beside_a_run_that_does_not"
COPIED_UNIT = "a_unit_folder_holding_a_copy_of_another_units_record"
NOT_CHECKED_FILES_NOT_HELD = "a_run_that_does_not_hold_with_its_cited_files_not_held"
UNFINISHED_CASE = "a_record_whose_check_could_not_be_finished"
FIRST_RUN = "0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43"
SECOND_RUN = "1c5e8a47-2d6f-4b90-8c13-7e4a5d9b0f21"
RUNS_WITH_A_PROBLEM = (
    ("a_run_of_another_organization", "run_of_another_organization"),
    ("a_run_of_another_server", "run_of_another_server"),
    ("a_run_that_ended_outside_the_period", "run_ended_outside_the_period"),
    ("a_run_folder_not_named_by_its_run", "run_folder_not_named_by_the_run"),
    ("an_accepted_record_the_package_does_not_hold", "accepted_record_not_packaged"),
    ("a_file_in_the_run_folder_that_no_record_cites", "file_cited_by_no_record"),
    ("a_record_whose_check_could_not_be_finished", "run_check_did_not_finish"),
)
NO_STATEMENT_PARTLY_CHECKED = "a_run_with_no_run_statement_in_a_period_with_one_run_list_held"
NO_STATEMENT_LISTED = "a_run_with_no_run_statement_that_the_run_list_says_none_was_issued_for"
FULLY_CHECKED_UNLISTED = (
    "a_run_with_no_run_statement_in_a_period_whose_run_lists_were_all_checked_that_no_run_list_lists"
)
RUN_GAPS = ("runs_listed_without_a_statement", "runs_in_package_not_listed", "runs_with_problems")


def test_counts_are_per_record_by_verdict_evidence_status_trust_level_and_its_reason() -> None:
    assert _facts(DEPLOYED).counts == (RecordCount("met", "has_gaps", "policy_enforced", "run_statement", 1),)
    assert _facts(DEPLOYED).records_in_package == _facts(DEPLOYED).records_read == 1


def test_a_record_without_a_report_is_not_counted_and_is_a_gap() -> None:
    assert _facts(NO_FILES).counts == ()
    assert _facts(NO_FILES).records_in_package == _facts(NO_FILES).records_read == 1
    assert len(_facts(NO_FILES).gaps["records_not_checked"]) == 1


def test_a_record_that_failed_a_check_is_not_counted_and_is_a_gap_with_its_reason() -> None:
    facts = _facts(FAILED)
    assert facts.counts == () and facts.served_exceptions == () and facts.project_exceptions_files == ()
    assert facts.records_read == 1
    (gap,) = facts.gaps["records_with_a_problem"]
    assert (gap["unit"], gap["reason"]) == ("root", "integrity_failed")
    assert facts.gaps["records_not_checked"] == ()


def test_a_record_is_not_a_record_with_a_problem_when_its_reason_is_an_ordinary_one() -> None:
    for name in (DEPLOYED, SAMPLE, NO_STATEMENT):
        assert _facts(name).gaps["records_with_a_problem"] == ()


def test_a_run_statement_the_reader_refuses_leaves_its_records_unchecked_and_the_run_with_a_problem() -> None:
    facts = _facts(REFUSED)
    assert facts.gaps["runs_with_problems"][0]["reasons"] == ["not_json"]
    (gap,) = facts.gaps["records_not_checked"]
    assert gap["reason"] == "run_not_checked" and facts.counts == ()


def test_a_record_that_cannot_be_read_is_in_the_package_and_not_read() -> None:
    facts = _facts(UNREAD)
    assert (facts.records_in_package, facts.records_read) == (1, 0)
    assert facts.gaps["records_not_checked"][0]["reason"] == "record_not_read"


def test_a_readings_list_that_is_not_the_package_runs_raises() -> None:
    found = inputs(DEPLOYED)
    with pytest.raises(RuntimeError, match="exactly the run folders the package holds"):
        period_report_facts(found.package, [], found.population)


def test_a_record_not_read_is_not_counted_and_is_a_gap() -> None:
    found = inputs(DEPLOYED)
    (run,) = found.runs
    (record,) = run.records
    unread = replace(run, records=(replace(record, car=None, report=None, not_checked_because="record_not_read"),))
    facts = period_report_facts(found.package, [unread], found.population)
    assert facts.counts == () and facts.records_in_package == 1 and facts.records_read == 0
    assert facts.gaps["records_not_checked"] == (
        {"run_id": run.packaged.run_id, "unit": "root", "reason": "record_not_read", "files_not_held": 0},
    )


def test_a_record_read_whose_check_could_not_be_finished_is_not_counted_and_is_a_gap() -> None:
    (gap,) = _facts(UNFINISHED).gaps["records_not_checked"]
    assert (gap["reason"], gap["files_not_held"]) == ("check_did_not_finish", 0)
    assert _facts(UNFINISHED).counts == () and _facts(UNFINISHED).records_read == 1


def test_a_record_whose_cited_files_are_not_held_is_a_gap_with_the_files_not_held() -> None:
    (gap,) = _facts(NO_FILES).gaps["records_not_checked"]
    assert gap["reason"] == "cited_files_not_held" and gap["files_not_held"] == 65


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_counts_are_sorted_by_verdict_evidence_status_trust_level_and_its_reason(case: dict[str, Any]) -> None:
    keys = [
        (each.verdict, each.evidence_status, each.trust_level, each.trust_level_reason)
        for each in _facts(case["name"]).counts
    ]
    assert keys == sorted(keys) and len(keys) == len(set(keys))


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_each_record_is_counted_or_in_exactly_one_gap(case: dict[str, Any]) -> None:
    found, facts = inputs(case["name"]), _facts(case["name"])
    not_checked = {(gap["run_id"], gap["unit"]) for gap in facts.gaps["records_not_checked"]}
    with_a_problem = {(gap["run_id"], gap["unit"]) for gap in facts.gaps["records_with_a_problem"]}
    counted = {
        (run.packaged.run_id, record.unit) for run in found.runs for record in run.records if record.claims is not None
    }
    assert not (not_checked & with_a_problem) and not (counted & (not_checked | with_a_problem))
    assert sum(each.records for each in facts.counts) == len(counted)
    assert len(counted) + len(not_checked) + len(with_a_problem) == facts.records_in_package


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_each_held_run_that_is_not_clean_is_in_a_run_gap(case: dict[str, Any]) -> None:
    found, facts = inputs(case["name"]), _facts(case["name"])
    in_a_gap = {gap["run_id"] for key in RUN_GAPS for gap in facts.gaps[key]}
    for run in found.runs:
        if run.problems or run.statement_refusal or run.statement is None:
            assert run.packaged.run_id in in_a_gap


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_runs_without_a_statement_agree_in_the_population_the_report_and_the_table(case: dict[str, Any]) -> None:
    found, facts = inputs(case["name"]), _facts(case["name"])
    expected = {(run.run_id, run.ended_at, run.reason) for run in found.population.runs_without_a_statement}
    assert {
        (gap["run_id"], gap["ended_at"], gap["reason"]) for gap in facts.gaps["runs_listed_without_a_statement"]
    } == (expected)
    none_issued = {
        (row.run_id, row.run_statement_reason)
        for row in population_rows(found.package, found.runs, found.population)
        if row.run_statement == "none_issued"
    }
    assert none_issued == {(run_id, reason) for run_id, _, reason in expected}


def test_a_run_the_run_list_gives_a_reason_for_having_no_statement_is_not_counted_twice() -> None:
    facts = _facts(NO_STATEMENT_LISTED)
    run_id = "5e2d9b51-6c83-4fa7-b104-a2d8e3f59c26"
    assert run_id in [gap["run_id"] for gap in facts.gaps["runs_listed_without_a_statement"]]
    assert run_id not in [gap["run_id"] for gap in facts.gaps["runs_with_problems"]]
    held = next(run for run in inputs(NO_STATEMENT_LISTED).runs if run.packaged.run_id == run_id)
    assert [problem.reason for problem in held.problems] == ["run_statement_missing"]


def test_a_run_with_no_statement_that_no_run_list_gives_a_reason_for_is_a_run_with_problems() -> None:
    gaps = _facts(NO_STATEMENT_PARTLY_CHECKED).gaps
    assert {"run_id": "7f2a9c14-3b5d-4e86-a1c7-9d0e2b4f6a83", "reasons": ["run_statement_missing"]} in gaps[
        "runs_with_problems"
    ]


def test_a_run_with_no_statement_in_a_fully_checked_period_that_no_run_list_lists_is_in_the_package_not_listed() -> (
    None
):
    facts = _facts(FULLY_CHECKED_UNLISTED)
    assert facts.gaps["months_not_checked"] == ()
    assert facts.gaps["runs_in_package_not_listed"] == (
        {"run_id": "7f2a9c14-3b5d-4e86-a1c7-9d0e2b4f6a83", "ended_at": None},
    )
    assert _json(FULLY_CHECKED_UNLISTED)["gaps"]["runs_in_package_not_listed"][0]["ended_at"] is None


def test_counts_list_only_combinations_that_occur_sorted() -> None:
    counts = _facts("two_runs_that_hold").counts
    assert [(each.verdict, each.evidence_status, each.trust_level, each.records) for each in counts] == [
        ("met", "has_gaps", "policy_enforced", 1),
        ("not_met", "has_gaps", "policy_enforced", 1),
    ]
    assert {each.trust_level_reason for each in counts} == {"run_statement"}


def test_a_run_with_no_run_statement_counts_no_record() -> None:
    assert _facts(NO_STATEMENT).counts == () and len(_facts(NO_STATEMENT).gaps["records_not_checked"]) == 2


def test_each_served_exception_lists_the_records_that_used_it() -> None:
    served = _json("a_run_that_used_served_exceptions")["exceptions_used"]["served"]
    assert [each["exception_id"] for each in served] == ["exc_0000", "exc_0004"]
    assert all(each["excepted_failures"] == 1 and len(each["records"]) == 1 for each in served)
    assert served[0]["records"] == [{"run_id": FIRST_RUN, "unit": "root"}]


def test_runs_without_a_statement_come_from_the_population() -> None:
    gaps = _facts(RUN_LISTS).gaps["runs_listed_without_a_statement"]
    population = inputs(RUN_LISTS).population
    assert [(gap["run_id"], gap["ended_at"], gap["reason"]) for gap in gaps] == sorted(
        (run.run_id, run.ended_at, run.reason) for run in population.runs_without_a_statement
    )
    assert len(gaps) == 4


def test_a_held_run_with_no_statement_that_the_run_list_gives_a_reason_for_is_in_that_gap() -> None:
    gaps = _facts(NO_STATEMENT_LISTED).gaps["runs_listed_without_a_statement"]
    assert "5e2d9b51-6c83-4fa7-b104-a2d8e3f59c26" in [gap["run_id"] for gap in gaps]
    assert len(gaps) == 4


def test_a_listed_run_not_in_the_package_is_a_gap() -> None:
    assert _facts(RUN_LISTS).gaps["runs_listed_not_in_package"] == (
        {"run_id": "0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43", "ended_at": "2026-10-29T02:35:00.000Z"},
    )


def test_a_run_the_package_holds_that_no_run_list_lists_is_a_gap() -> None:
    # The run has a problem, so its statement is not relied on and gives no end time.
    assert _facts(NOT_LISTED).gaps["runs_in_package_not_listed"] == (
        {"run_id": "0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43", "ended_at": None},
    )


def test_a_month_not_checked_and_the_runs_open_after_the_period_are_gaps() -> None:
    gaps = _facts(NOT_HELD_MONTH).gaps
    assert gaps["months_not_checked"] == ({"month": "2026-11", "reason": "no_run_list_held"},)
    assert gaps["runs_open_after_the_period"] == ({"month": "2026-11", "count": None, "reason": "month_not_checked"},)
    assert _facts(RUN_LISTS).gaps["runs_open_after_the_period"] == ({"month": "2026-10", "count": 1, "reason": None},)


def test_a_period_whose_last_month_was_not_checked_says_so_and_never_gives_an_empty_list() -> None:
    for name in (NO_STATEMENT_PARTLY_CHECKED, NOT_HELD_MONTH):
        (gap,) = _facts(name).gaps["runs_open_after_the_period"]
        assert gap["count"] is None and gap["reason"] == "month_not_checked"


def test_a_run_whose_folder_does_not_hold_is_a_run_with_problems_with_its_reasons() -> None:
    assert _facts(NO_STATEMENT).gaps["runs_with_problems"] == (
        {"run_id": "0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43", "reasons": ["run_statement_missing"]},
        {"run_id": "1c5e8a47-2d6f-4b90-8c13-7e4a5d9b0f21", "reasons": ["run_statement_missing"]},
    )


def test_a_unit_the_statement_names_without_an_accepted_record_is_a_gap() -> None:
    (gap,) = _facts("a_run_of_two_units_one_without_an_accepted_record").gaps["units_without_an_accepted_record"]
    assert (gap["run_id"], gap["unit"]) == ("bc55b5d0-8c51-58c2-95c5-696009fd7d35", "left-out")


def test_run_list_problems_leave_out_those_another_gap_lists() -> None:
    found = inputs(RUN_LISTS)
    problems = [
        *found.population.problems,
        RunListProblem("two_run_lists_for_one_month", "a"),
        RunListProblem("two_run_lists_for_one_month", "b"),
        RunListProblem("run_list_file_refused", "c"),
    ]
    facts = period_report_facts(found.package, found.runs, replace(found.population, problems=problems))
    assert facts.gaps["run_list_problems"] == (
        {"reason": "run_list_file_refused", "count": 1},
        {"reason": "two_run_lists_for_one_month", "count": 2},
    )
    assert "listed_run_not_packaged" in [problem.reason for problem in found.population.problems]


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_every_gap_key_is_always_present(case: dict[str, Any]) -> None:
    assert list(_json(case["name"])["gaps"]) == sorted(PERIOD_REPORT_GAPS)
    assert tuple(_facts(case["name"]).gaps) == PERIOD_REPORT_GAPS


def test_the_gaps_of_a_package_with_no_runs_and_no_run_lists_are_all_present_and_empty() -> None:
    empty = period_report_facts(package_listing({}), [], PackagePopulation())
    assert tuple(empty.gaps) == PERIOD_REPORT_GAPS and not any(empty.gaps.values())


def test_every_disclaimer_names_display_words_that_exist() -> None:
    assert PERIOD_REPORT_DISCLAIMERS == (
        "always_shown.compliance",
        "audit_package.does_not_show",
        "period_report.does_not_show",
    )
    for path in PERIOD_REPORT_DISCLAIMERS:
        found: Any = DISPLAY_WORDS
        for part in path.split("."):
            found = getattr(found, part)
        assert found


def test_the_facts_json_is_canonical() -> None:
    for case in CASES:
        data = case_period_report(case, verify_es256)
        assert canonical_bytes(json.loads(data)) == data


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_period_report_facts_reproduce_every_vector_byte_for_byte(case: dict[str, Any]) -> None:
    assert case_period_report(case, verify_es256) == (PERIOD_REPORT_VECTORS / case["file"]).read_bytes()


@pytest.mark.parametrize(("name", "reason"), RUNS_WITH_A_PROBLEM)
def test_a_record_in_a_run_with_a_problem_is_not_counted_and_the_run_is_listed_with_its_problem(
    name: str, reason: str
) -> None:
    facts = _facts(name)
    assert facts.counts == () and facts.served_exceptions == () and facts.project_exceptions_files == ()
    assert reason in facts.gaps["runs_with_problems"][0]["reasons"]
    assert facts.gaps["records_with_a_problem"] == ()


def test_a_record_copied_into_another_units_folder_is_not_counted_twice() -> None:
    facts = _facts(COPIED_UNIT)
    assert facts.counts == () and len(facts.gaps["records_not_checked"]) == 2


def test_a_run_that_holds_is_counted_beside_a_run_that_does_not() -> None:
    facts = _facts(GOOD_BESIDE_BAD)
    assert facts.counts == (RecordCount("met", "has_gaps", "policy_enforced", "run_statement", 1),)
    (gap,) = facts.gaps["runs_with_problems"]
    assert gap["run_id"] == SECOND_RUN


def test_a_record_that_fails_its_own_integrity_check_is_a_record_with_a_problem_whether_or_not_its_files_are_held() -> (
    None
):
    for name in (FAILED, FAILED_NO_FILES):
        facts = _facts(name)
        assert facts.counts == () and facts.gaps["records_not_checked"] == ()
        (gap,) = facts.gaps["records_with_a_problem"]
        assert gap["reason"] == "integrity_failed"


def test_a_record_that_fails_its_own_integrity_check_in_a_run_with_a_problem_is_not_checked() -> None:
    facts = _facts(FAILED_IN_A_BAD_RUN)
    assert facts.gaps["records_with_a_problem"] == ()
    (gap,) = facts.gaps["records_not_checked"]
    assert gap["reason"] == "run_not_checked"


def test_a_run_that_does_not_hold_gives_the_report_no_fact_from_its_statement() -> None:
    facts = _facts("a_run_the_run_list_does_not_list")
    (gap,) = facts.gaps["runs_in_package_not_listed"]
    assert gap["ended_at"] is None and facts.gaps["units_without_an_accepted_record"] == ()


def test_a_record_of_a_run_that_does_not_hold_keeps_run_not_checked_when_its_files_are_not_held_too() -> None:
    (gap,) = _facts(NOT_CHECKED_FILES_NOT_HELD).gaps["records_not_checked"]
    assert gap["reason"] == "run_not_checked" and gap["files_not_held"] > 0


def test_the_problem_the_unfinished_case_names_is_the_problem_of_its_run() -> None:
    case = next(case for case in CASES if case["name"] == UNFINISHED_CASE)
    named = case["expected"]["problems"]
    given = [
        {"run_id": run.packaged.run_id, "reason": problem.reason, "problem": problem.problem}
        for run in inputs(UNFINISHED_CASE).runs
        for problem in run.problems
    ]
    assert named == given


@pytest.mark.parametrize(
    ("name", "trust"),
    [
        ("a_rolled_out_deploy_run_whose_package_holds_every_record_its_run_statement_accepts", "policy_enforced"),
        ("a_rolled_out_deploy_run_whose_package_holds_none_of_the_other_records", "self_attested"),
        ("a_rolled_out_deploy_run_whose_other_records_are_given_beside_the_package", "policy_enforced"),
    ],
)
def test_a_rolled_out_deploy_is_counted_as_policy_enforced_only_when_every_record_its_run_statement_accepts_is_held(
    name: str, trust: str
) -> None:
    (count,) = _facts(name).counts
    assert (count.trust_level, count.records) == (trust, 1)


def test_a_rolled_out_deploy_given_a_wrong_other_record_is_not_counted_and_is_a_record_with_a_problem() -> None:
    facts = _facts("a_rolled_out_deploy_run_given_an_other_record_that_is_not_that_record")
    assert facts.counts == () and len(facts.gaps["records_with_a_problem"]) == 1


def test_a_run_whose_statement_key_is_not_listed_is_named_with_its_reason_and_not_counted() -> None:
    facts = _facts("a_run_whose_statement_names_a_key_the_signing_keys_file_does_not_list")
    assert facts.counts == ()
    (gap,) = facts.gaps["runs_with_problems"]
    assert (gap["run_id"], gap["reasons"]) == (FIRST_RUN, ["key_not_trusted"])


def test_a_record_whose_signing_key_is_not_listed_is_named_with_its_reason_and_not_counted() -> None:
    facts = _facts("a_record_whose_bundle_names_a_key_the_signing_keys_file_does_not_list")
    assert facts.counts == ()
    (gap,) = facts.gaps["records_with_a_problem"]
    assert (gap["run_id"], gap["unit"], gap["reason"]) == (FIRST_RUN, "root", "signing_key_not_held")
