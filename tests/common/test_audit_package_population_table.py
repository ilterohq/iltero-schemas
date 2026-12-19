"""The population table: one row for each run and unit the package and its run lists speak of."""

from __future__ import annotations

from dataclasses import fields, replace

import pytest

from iltero_schemas.audit_package import (
    POPULATION_COLUMNS,
    PopulationRow,
    RunReading,
    packaged_runs,
    population_rows,
)
from iltero_schemas.audit_package.period_report_gaps import NOT_ASSIGNED
from iltero_schemas.run_list import PackagePopulation
from iltero_schemas.vectors.audit_package_population_inputs import case_package_inputs
from iltero_schemas.vectors.audit_package_run_inputs import RUN_FOLDER, package_listing
from tests.common.population_inputs import CASES, inputs

TWO_UNITS = "a_run_of_two_units_one_without_an_accepted_record"
SAMPLE = "the_sample_package_with_its_cited_files_given"
NO_FILES = "the_sample_package_with_no_cited_file_given"
RUN_LISTS = "runs_a_run_list_lists_with_no_run_statement_and_with_one_that_is_not_in_the_package"
NOT_HELD_MONTH = "a_month_whose_run_list_is_not_held"
DEPLOYED = "a_deployed_run"
REFUSED = "a_run_statement_the_reader_refuses"
UNREAD = "a_record_that_cannot_be_read"
FIRST_RUN = "0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43"
UNFINISHED = "a_record_whose_check_could_not_be_finished"
FAILED = "a_record_that_fails_its_integrity_check"
NO_STATEMENT_PARTLY_CHECKED = "a_run_with_no_run_statement_in_a_period_with_one_run_list_held"
NO_STATEMENT_LISTED = "a_run_with_no_run_statement_that_the_run_list_says_none_was_issued_for"
NO_STATEMENT = "two_runs_with_no_run_statement"
EXPECTED_COLUMNS = (
    "run_id,held_in_package,run_list_listing,run_statement,run_statement_reason,run_statement_digest,run_problems,"
    "activity,environment,production,opened_at,ended_at,ending,ending_reason,unit,record_check,record_digest,"
    "record_id,accepted_stages,trust_level,trust_level_reason,verdict,verdict_reason,evidence_status,approvals_kept,"
    "approvals,independent_approvals,independent_approver_accounts,approvers,approval_identity,commit_review,"
    "commit_review_check,served_exceptions_used,project_exceptions_files,deploy_ci_system,deploy_ci_instance,"
    "deploy_repository,deploy_repository_id,deploy_commit,deploy_ci_run_id,deploy_ci_run_attempt,deploy_ci_job_id,"
    "deploy_attempt_started_by,deploy_window_start,deploy_window_end"
).split(",")


def _rows(name: str) -> tuple[PopulationRow, ...]:
    found = inputs(name)
    return population_rows(found.package, found.runs, found.population)


def test_the_columns_are_the_row_fields_in_order() -> None:
    assert POPULATION_COLUMNS == tuple(field.name for field in fields(PopulationRow))
    assert list(POPULATION_COLUMNS) == EXPECTED_COLUMNS
    assert len(POPULATION_COLUMNS) == 45


def test_a_run_with_two_units_gives_one_row_per_unit_with_the_run_columns_repeated() -> None:
    first, second = _rows(TWO_UNITS)
    assert (first.unit, second.unit) == ("database", "left-out")
    run_columns = POPULATION_COLUMNS[: POPULATION_COLUMNS.index("unit")]
    assert [getattr(first, name) for name in run_columns] == [getattr(second, name) for name in run_columns]


def test_a_unit_the_statement_names_without_a_record_is_a_row_with_no_record_accepted() -> None:
    _, left_out = _rows(TWO_UNITS)
    assert left_out.record_check == "no_record_accepted"
    assert (left_out.record_digest, left_out.record_id, left_out.trust_level) == (None, None, None)


def test_a_run_with_no_unit_is_one_row_with_an_empty_unit() -> None:
    package = package_listing({f"{RUN_FOLDER}/other-file": ("sha256:" + "0" * 64, 0)})
    (packaged,) = packaged_runs(package)
    (row,) = population_rows(package, [RunReading(packaged, None, None, (), ())], PackagePopulation())
    assert (row.run_id, row.unit, row.run_statement, row.record_check) == (packaged.run_id, "", "missing", None)


def test_a_run_listed_as_ended_and_not_in_the_package_is_a_row_not_held_in_the_package() -> None:
    rows = _rows(RUN_LISTS)
    assert len(rows) == 5 and not any(row.held_in_package for row in rows)
    assert {row.run_statement for row in rows} == {"none_issued", "not_in_package"}
    assert all(row.unit == "" and row.record_check is None for row in rows)


def test_a_run_in_a_month_not_checked_says_month_not_checked() -> None:
    (row,) = _rows(SAMPLE)
    assert row.run_list_listing == "month_not_checked"
    assert inputs(NOT_HELD_MONTH).population.months_not_checked


def test_a_run_listed_with_an_end_says_so() -> None:
    held = [row for row in _rows(NOT_HELD_MONTH) if row.held_in_package]
    assert [row.run_list_listing for row in held] == ["listed_with_an_end"]


def test_a_record_without_a_report_has_the_trust_level_not_assigned() -> None:
    (row,) = _rows(NO_FILES)
    assert (row.record_check, row.trust_level, row.trust_level_reason) == (
        "cited_files_not_held",
        NOT_ASSIGNED,
        None,
    )
    assert row.approval_identity is None and row.verdict is None


def test_a_record_with_a_report_has_the_trust_level_the_verifier_gave() -> None:
    (row,) = _rows(SAMPLE)
    assert (row.record_check, row.trust_level, row.trust_level_reason) == (
        "checked",
        "policy_enforced",
        "run_statement",
    )


def test_the_record_digest_is_the_digest_the_package_lists_for_the_record_file() -> None:
    found = inputs(SAMPLE)
    (row,) = _rows(SAMPLE)
    (run,) = found.runs
    assert row.record_digest == run.packaged.record_files["root"].prefixed_digest == run.records[0].record_file_digest


def test_a_record_the_statement_accepts_that_the_package_lacks_has_the_digest_the_statement_names() -> None:
    row = next(row for row in _rows(NOT_HELD_MONTH) if row.held_in_package)
    assert row.record_check == "accepted_not_in_package"
    (run,) = inputs(NOT_HELD_MONTH).runs
    assert run.statement is not None and row.record_digest == run.statement.statement.subject[0].record_digest


def test_the_deploy_window_runs_from_the_pre_deploy_token_to_the_run_end() -> None:
    (row,) = _rows(DEPLOYED)
    (run,) = inputs(DEPLOYED).runs
    assert run.statement is not None
    pre_deploy = next(
        stage for stage in run.statement.statement.predicate.units[0].stages if stage.stage == "pre_deploy"
    )
    assert row.deploy_window_start == pre_deploy.token_issued_at
    assert row.deploy_window_end == row.ended_at == run.statement.statement.predicate.run.ended_at
    assert row.deploy_attempt_started_by == "github:4410001" and row.deploy_ci_system == "github_actions"


def test_a_run_with_no_pre_deploy_stage_has_empty_deploy_columns() -> None:
    for row in _rows(TWO_UNITS):
        deploy = [getattr(row, name) for name in POPULATION_COLUMNS if name.startswith("deploy_")]
        assert deploy == [None] * len(deploy)


def test_approvers_are_a_list_when_the_record_kept_its_approvals_and_empty_when_it_did_not() -> None:
    (deployed,) = _rows(DEPLOYED)
    (sample,) = _rows(SAMPLE)
    assert deployed.approvals_kept == "kept" and deployed.approvals == deployed.independent_approvals == 2
    assert sample.approvals_kept == "not_supplied_by_the_server"
    assert (sample.approvals, sample.independent_approvals, sample.approvers) == (None, None, None)


def test_a_record_the_reader_could_not_check_leaves_what_it_says_of_itself_empty() -> None:
    for name in (NO_FILES, UNREAD, REFUSED):
        (row,) = _rows(name)
        assert row.record_check != "checked" and row.trust_level == NOT_ASSIGNED
        claims = (row.verdict, row.verdict_reason, row.evidence_status, row.approvals_kept, row.approvals)
        assert claims == (None,) * 5
        assert (row.approvers, row.commit_review, row.served_exceptions_used, row.project_exceptions_files) == (
            None,
            None,
            None,
            None,
        )


def test_a_record_that_failed_a_check_leaves_what_it_says_of_itself_empty_and_names_the_reason() -> None:
    (row,) = _rows(FAILED)
    assert (row.record_check, row.trust_level, row.trust_level_reason) == (
        "checked",
        "self_attested",
        "integrity_failed",
    )
    assert (row.verdict, row.evidence_status, row.approvals_kept, row.independent_approver_accounts) == (None,) * 4
    assert row.record_id is not None  # the record's own word for its id, kept as an identifier


def test_a_refused_run_statement_is_a_refused_row_and_its_records_are_not_checked() -> None:
    (row,) = _rows(REFUSED)
    assert (row.run_statement, row.run_statement_reason, row.record_check) == ("refused", "not_json", "run_not_checked")


def test_a_record_that_cannot_be_read_says_record_not_read() -> None:
    (row,) = _rows(UNREAD)
    assert row.record_check == "record_not_read" and row.record_id is None


def test_a_record_whose_check_could_not_be_finished_says_check_did_not_finish_and_is_not_assigned() -> None:
    (row,) = _rows(UNFINISHED)
    assert (row.record_check, row.trust_level) == ("check_did_not_finish", "not_assigned")
    assert row.record_id is not None and row.verdict is None


def test_the_inputs_of_a_record_vectors_case_are_its_package_files_its_predicate_and_its_given_files() -> None:
    case = next(case for case in CASES if case["name"] == "a_deployed_run")
    files, predicate, given = case_package_inputs(case)
    assert sorted(files) == [f"runs/{FIRST_RUN}/run-statement.json", f"runs/{FIRST_RUN}/units/root/car.json"]
    assert (predicate.period_start, predicate.period_end) == tuple(case["source"]["period"])
    assert given and all(key.startswith(f"{FIRST_RUN}/") for key in given)
    archive = next(case for case in CASES if case["source"]["kind"] == "archive")
    with pytest.raises(RuntimeError, match="only a case made of record vectors"):
        case_package_inputs(archive)


def test_a_held_run_with_no_statement_the_run_list_gives_a_reason_for_is_none_issued_with_that_reason() -> None:
    row = next(row for row in _rows(NO_STATEMENT_LISTED) if row.held_in_package and row.run_statement != "verified")
    assert (row.run_statement, row.run_statement_reason, row.run_list_listing) == (
        "none_issued",
        "signing_failed",
        "listed_with_an_end",
    )


def test_a_held_run_with_no_statement_in_a_period_with_a_month_not_checked_is_month_not_checked() -> None:
    row = next(row for row in _rows(NO_STATEMENT_PARTLY_CHECKED) if row.run_statement == "missing")
    assert row.run_list_listing == "month_not_checked"
    assert inputs(NO_STATEMENT_PARTLY_CHECKED).population.months_checked


def test_the_accepted_stages_and_the_deploy_commit_come_from_the_run_statement() -> None:
    (row,) = _rows(DEPLOYED)
    assert row.accepted_stages == ("plan", "pre_deploy", "post_deploy")
    assert row.deploy_commit and row.independent_approver_accounts is not None


def test_a_run_the_run_list_does_not_list_says_not_listed() -> None:
    row = next(row for row in _rows("a_run_the_run_list_does_not_list") if row.held_in_package)
    assert row.run_list_listing == "not_listed"


@pytest.mark.parametrize("name", [SAMPLE, RUN_LISTS, NOT_HELD_MONTH, TWO_UNITS, NO_STATEMENT])
def test_rows_are_sorted_by_run_id_then_unit(name: str) -> None:
    rows = _rows(name)
    keys = [(row.run_id, row.unit) for row in rows]
    assert keys == sorted(keys)


def test_runs_that_are_not_the_package_runs_raise() -> None:
    found = inputs(TWO_UNITS)
    with pytest.raises(RuntimeError, match="exactly the run folders the package holds"):
        population_rows(found.package, [], found.population)
    with pytest.raises(RuntimeError, match="exactly the run folders the package holds"):
        population_rows(
            found.package,
            [replace(found.runs[0], packaged=replace(found.runs[0].packaged, run_id="x"))],
            found.population,
        )


def test_a_held_run_with_no_statement_in_a_fully_checked_period_that_no_run_list_lists_is_not_listed() -> None:
    name = "a_run_with_no_run_statement_in_a_period_whose_run_lists_were_all_checked_that_no_run_list_lists"
    row = next(row for row in _rows(name) if row.run_id == "7f2a9c14-3b5d-4e86-a1c7-9d0e2b4f6a83")
    assert (row.run_statement, row.run_list_listing) == ("missing", "not_listed")
    assert inputs(name).population.months_not_checked == []
