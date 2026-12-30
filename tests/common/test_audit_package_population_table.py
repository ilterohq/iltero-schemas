"""The population table: one row for each run and unit the package and its run lists speak of."""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping
from dataclasses import fields, replace

import pytest

from iltero_schemas.audit_package import (
    POPULATION_COLUMNS,
    PopulationRow,
    RunReading,
    packaged_runs,
    population_rows,
    record_store_key,
)
from iltero_schemas.audit_package.period_report_gaps import NOT_ASSIGNED
from iltero_schemas.models.common.report_unit_records import UnitRecordsProblem
from iltero_schemas.run_list import PackagePopulation, package_population, verify_run_list
from iltero_schemas.vectors.audit_package_population_inputs import RunFiles, case_package_inputs, run_reading
from iltero_schemas.vectors.audit_package_run_inputs import RUN_FOLDER, package_listing
from iltero_schemas.vectors.vector_trust_sets import RUN_LIST_TRUST_SETS, vector_trust_sets
from iltero_schemas.verifier.unit_records import accepted_records
from tests.common.population_inputs import CASES, inputs
from tests.conftest import VECTORS
from tests.server_runs import verify_es256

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
FAILED = "a_record_that_fails_its_integrity_check_with_its_cited_files_held"
FAILED_NO_FILES = "a_record_that_fails_its_integrity_check_with_its_cited_files_not_held"
FAILED_IN_A_BAD_RUN = "a_record_that_fails_its_integrity_check_in_a_run_with_another_problem"
GOOD_BESIDE_BAD = "a_run_that_holds_beside_a_run_that_does_not"
COPIED_UNIT = "a_unit_folder_holding_a_copy_of_another_units_record"
NOT_CHECKED_FILES_NOT_HELD = "a_run_that_does_not_hold_with_its_cited_files_not_held"
NO_STATEMENT_PARTLY_CHECKED = "a_run_with_no_run_statement_in_a_period_with_one_run_list_held"
NO_STATEMENT_LISTED = "a_run_with_no_run_statement_that_the_run_list_says_none_was_issued_for"
NO_STATEMENT = "two_runs_with_no_run_statement"
EXPECTED_COLUMNS = (
    "package_id,package_statement_digest,package_signed,period_start,period_end,months_not_checked,run_id,"
    "held_in_package,run_list_listing,run_statement,"
    "run_statement_reason,run_statement_digest,run_problems,activity,environment,production,opened_at,ended_at,ending,"
    "ending_reason,kept_file_storage_when_opened,kept_file_storage_problem_when_opened,"
    "when_kept_file_storage_is_not_attested,when_kept_file_storage_is_not_attested_source,"
    "when_kept_file_storage_is_not_attested_policy_version,unit,record_check,record_digest,"
    "record_id,accepted_stages,trust_level,trust_level_reason,verdict,verdict_reason,evidence_status,approvals_kept,"
    "approvals,independent_approvals,independent_approver_accounts,approvals_by_neither_a_starter_nor_an_author,approvers,"
    "approval_identity,commit_review,"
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
    assert len(POPULATION_COLUMNS) == 57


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
    assert row.approval_identity is not None and row.commit_review_check is not None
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


def test_the_record_of_a_run_whose_statement_key_is_not_listed_is_not_checked_and_shows_none_of_its_claims() -> None:
    (row,) = _rows("a_run_whose_statement_names_a_key_the_signing_keys_file_does_not_list")
    assert row.record_check != "checked" and row.trust_level_reason is None
    assert (row.verdict, row.evidence_status, row.approvals) == (None, None, None)


def test_a_record_whose_signing_key_is_not_listed_shows_the_reason_and_none_of_its_claims() -> None:
    (row,) = _rows("a_record_whose_bundle_names_a_key_the_signing_keys_file_does_not_list")
    assert (row.record_check, row.trust_level) == ("checked", "self_attested")
    assert row.trust_level_reason == "signing_key_not_held" and row.record_id is not None
    assert (row.verdict, row.evidence_status, row.approvals) == (None, None, None)


def test_the_inputs_of_a_record_vectors_case_are_its_package_files_its_predicate_and_its_given_files() -> None:
    case = next(case for case in CASES if case["name"] == "a_deployed_run")
    files, predicate, given = case_package_inputs(case)
    assert [path for path in sorted(files) if "/other-records/" not in path] == [
        f"runs/{FIRST_RUN}/run-statement.json",
        f"runs/{FIRST_RUN}/units/root/car.json",
    ]
    assert len([path for path in files if f"runs/{FIRST_RUN}/other-records/root/" in path]) == 2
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


def test_every_row_names_its_package_by_its_id_and_the_digest_of_its_statement() -> None:
    for name in (SAMPLE, RUN_LISTS, NOT_HELD_MONTH, TWO_UNITS, NO_STATEMENT):
        found = inputs(name)
        predicate = found.package.statement.predicate
        rows = _rows(name)
        assert {(row.package_id, row.package_statement_digest) for row in rows} == {
            (predicate.package_id, found.package.digest)
        }


def test_the_package_columns_come_first() -> None:
    assert POPULATION_COLUMNS[:2] == ("package_id", "package_statement_digest")


@pytest.mark.parametrize(
    ("name", "reason", "record_check"),
    [
        ("a_run_of_another_organization", "run_of_another_organization", "run_not_checked"),
        ("a_run_of_another_server", "run_of_another_server", "run_not_checked"),
        ("a_run_that_ended_outside_the_period", "run_ended_outside_the_period", "run_not_checked"),
        ("a_run_folder_not_named_by_its_run", "run_folder_not_named_by_the_run", "run_not_checked"),
        ("an_accepted_record_the_package_does_not_hold", "accepted_record_not_packaged", "run_not_checked"),
        ("a_file_in_the_run_folder_that_no_record_cites", "file_cited_by_no_record", "run_not_checked"),
        (UNFINISHED, "run_check_did_not_finish", "check_did_not_finish"),
    ],
)
def test_a_record_in_a_run_with_a_problem_has_no_trust_level_and_says_nothing_of_itself(
    name: str, reason: str, record_check: str
) -> None:
    (row,) = _rows(name)
    assert reason in (row.run_problems or ())
    assert row.record_check == record_check
    assert (row.trust_level, row.verdict, row.approval_identity, row.commit_review_check) == (
        NOT_ASSIGNED,
        None,
        None,
        None,
    )


def test_a_unit_folder_that_holds_another_units_record_leaves_both_records_of_the_run_unchecked() -> None:
    rows = _rows(COPIED_UNIT)
    assert [row.record_check for row in rows] == ["run_not_checked", "run_not_checked"]
    assert all("unit_folder_not_named_by_its_unit" in (row.run_problems or ()) for row in rows)


def test_a_run_that_holds_is_still_checked_beside_a_run_that_does_not() -> None:
    good, bad = _rows(GOOD_BESIDE_BAD)
    assert (good.record_check, good.trust_level) == ("checked", "policy_enforced")
    assert (bad.record_check, bad.trust_level) == ("run_not_checked", NOT_ASSIGNED)


def test_a_record_that_fails_its_own_integrity_check_is_checked_and_failed_whether_or_not_its_files_are_held() -> None:
    for name in (FAILED, FAILED_NO_FILES):
        (row,) = _rows(name)
        assert (row.record_check, row.trust_level, row.trust_level_reason) == (
            "checked",
            "self_attested",
            "integrity_failed",
        )
        assert row.verdict is None
    (reading,) = inputs(FAILED_NO_FILES).runs[0].records
    assert reading.files_not_held == 0


def test_a_record_that_fails_its_own_integrity_check_in_a_run_with_a_problem_is_not_checked() -> None:
    (row,) = _rows(FAILED_IN_A_BAD_RUN)
    assert (row.record_check, row.trust_level, row.trust_level_reason) == ("run_not_checked", NOT_ASSIGNED, None)


def test_a_record_not_read_beats_a_run_not_checked_and_a_run_not_checked_beats_files_not_held() -> None:
    (unread,) = _rows("a_record_that_cannot_be_read")
    assert unread.record_check == "record_not_read" and "accepted_record_not_packaged" in (unread.run_problems or ())
    (not_checked,) = _rows(NOT_CHECKED_FILES_NOT_HELD)
    assert not_checked.record_check == "run_not_checked"
    (reading,) = inputs(NOT_CHECKED_FILES_NOT_HELD).runs[0].records
    assert reading.files_not_held > 0


def test_a_run_that_does_not_hold_has_run_columns_from_the_run_list_when_it_lists_the_run_and_none_otherwise() -> None:
    listed = next(row for row in _rows(NOT_HELD_MONTH) if row.held_in_package)
    assert listed.run_problems and (listed.activity, listed.environment) == ("iac_change", "production")
    assert (listed.accepted_stages, listed.deploy_commit) == (None, None)
    assert listed.run_statement == "verified" and listed.run_statement_digest is not None
    for name in ("a_run_of_another_server", "a_run_folder_not_named_by_its_run", "a_run_that_ended_outside_the_period"):
        (row,) = _rows(name)
        columns = [getattr(row, field) for field in ("activity", "environment", "ended_at", "accepted_stages")]
        assert columns == [None] * 4 and row.deploy_commit is None and row.run_statement_digest is not None


class _GivenFilesAsked(Mapping[str, bytes]):
    """The files given beside a package, which remembers each file it is asked for."""

    def __init__(self, given: Mapping[str, bytes]) -> None:
        self._given = given
        self.asked: list[str] = []

    def __getitem__(self, key: str) -> bytes:
        self.asked.append(key)
        return self._given[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._given)

    def __len__(self) -> int:
        return len(self._given)


def _files_asked_for(name: str) -> list[str]:
    case = next(case for case in CASES if case["name"] == name)
    files, _, given = case_package_inputs(case)
    asked = _GivenFilesAsked(given)
    found = inputs(name)
    run_reading(found.runs[0].packaged, found.package, RunFiles(files, asked), False, verify_es256)
    # The records the run statement accepts for the unit are asked for too: they are not cited files.
    statement = found.runs[0].statement
    assert statement is not None
    accepted = {
        record_store_key(found.runs[0].packaged.run_id, each.digest)
        for unit in statement.statement.predicate.units
        for each in accepted_records(statement.statement.predicate, unit.unit)
    }
    return [key for key in asked.asked if key not in accepted]


@pytest.mark.parametrize("name", [FAILED, FAILED_NO_FILES, FAILED_IN_A_BAD_RUN])
def test_no_cited_file_is_opened_for_a_record_that_fails_its_own_integrity_check(name: str) -> None:
    assert _files_asked_for(name) == []


def test_the_cited_files_of_a_record_that_holds_its_integrity_checks_are_opened() -> None:
    assert _files_asked_for(DEPLOYED) != []


MISNAMED_WITH_ANOTHER_UNIT = "a_run_folder_not_named_by_its_run_whose_statement_names_a_unit_it_lacks"


def test_a_folder_named_by_another_run_gets_rows_only_for_the_unit_folders_the_package_holds() -> None:
    assert [(row.unit, row.record_check) for row in _rows(MISNAMED_WITH_ANOTHER_UNIT)] == [
        ("database", "run_not_checked")
    ]


def test_a_folder_named_by_its_run_keeps_the_rows_of_the_units_its_statement_names_when_the_run_does_not_hold() -> None:
    rows = _rows("a_run_with_no_run_statement_in_a_period_with_one_run_list_held")
    own = next(row for row in rows if row.record_check == "accepted_not_in_package")
    assert "accepted_record_not_packaged" in (own.run_problems or ()) and own.record_digest is not None
    assert own.trust_level is None and own.accepted_stages is None


def _population_with_the_statement_in_a_folder_of(folder: str) -> PackagePopulation:
    """The comparison of a run-list case's package with its run lists, with the run's statement held by the folder
    ``folder`` of the same package instead of the folder named by the run."""
    found = inputs(NOT_HELD_MONTH)
    case = next(
        each
        for each in json.loads((VECTORS / "audit_packages_with_run_lists" / "cases.json").read_text(encoding="utf-8"))
        if each["name"] == "package_of_two_months_with_one_run_list"
    )
    keys = vector_trust_sets(RUN_LIST_TRUST_SETS)["development"]
    lists = {
        path: verify_run_list(json.dumps(document).encode("utf-8"), keys, verify_es256)
        for path, document in case["files"].items()
        if path.startswith("run-lists/")
    }
    (run,) = found.runs
    assert run.statement is not None
    return package_population(found.package, [replace(run.packaged, run_id=folder)], {folder: run.statement}, lists, ())


def test_a_statement_in_a_folder_named_by_another_run_says_nothing_of_the_folders_run_in_the_comparison() -> None:
    named_by_its_run = _population_with_the_statement_in_a_folder_of(FIRST_RUN)
    misnamed = _population_with_the_statement_in_a_folder_of("1c5e8a47-2d6f-4b90-8c13-7e4a5d9b0f21")
    assert named_by_its_run.listed_runs_not_packaged == ()
    assert "1c5e8a47-2d6f-4b90-8c13-7e4a5d9b0f21" not in misnamed.packaged_runs_not_listed
    assert [run.run_id for run in misnamed.listed_ended_runs] == [
        run.run_id for run in named_by_its_run.listed_ended_runs
    ]
    assert FIRST_RUN in misnamed.listed_runs_not_packaged


IMAGE_DEPLOY = "a_rolled_out_deploy_run_whose_package_holds_every_record_its_run_statement_accepts"
IMAGE_DEPLOY_WITH_NONE_HELD = "a_rolled_out_deploy_run_whose_package_holds_none_of_the_other_records"
IMAGE_DEPLOY_GIVEN_BESIDE = "a_rolled_out_deploy_run_whose_other_records_are_given_beside_the_package"
IMAGE_DEPLOY_GIVEN_WRONG = "a_rolled_out_deploy_run_given_an_other_record_that_is_not_that_record"


@pytest.mark.parametrize(
    ("name", "trust"),
    [
        (IMAGE_DEPLOY, ("policy_enforced", "run_statement")),
        (IMAGE_DEPLOY_WITH_NONE_HELD, ("self_attested", "other_records_not_given")),
        (IMAGE_DEPLOY_GIVEN_BESIDE, ("policy_enforced", "run_statement")),
        (IMAGE_DEPLOY_GIVEN_WRONG, ("self_attested", "other_record_wrong_file")),
    ],
)
def test_a_rolled_out_deploy_is_policy_enforced_only_when_every_record_its_run_statement_accepts_is_held_or_given(
    name: str, trust: tuple[str, str]
) -> None:
    (row,) = _rows(name)
    assert (row.record_check, row.run_problems, row.trust_level, row.trust_level_reason) == ("checked", (), *trust)


def test_a_package_that_holds_every_accepted_record_of_a_unit_lists_a_file_for_each_other_one() -> None:
    (run,) = inputs(IMAGE_DEPLOY).runs
    assert run.statement is not None
    (unit_files,) = run.packaged.other_record_files.values()
    others = {each.digest for each in accepted_records(run.statement.statement.predicate, "root")} - {
        run.packaged.record_files["root"].prefixed_digest
    }
    assert {file.prefixed_digest for file in unit_files} == others and len(others) == 2


REPLACED_BESIDE = "a_rolled_out_deploy_run_whose_package_holds_a_replaced_record_beside_the_records_that_count"
REPLACED_LEFT_OUT = "a_rolled_out_deploy_run_whose_package_leaves_out_a_replaced_record"
REPLACED_DIFFERENTLY = "a_rolled_out_deploy_run_whose_package_holds_a_replaced_record_that_holds_a_stage_differently"
NOT_A_RECORD_FILE = "a_rolled_out_deploy_run_whose_package_holds_a_file_that_is_no_record_under_the_digest_of_its_bytes"


@pytest.mark.parametrize(
    ("name", "trust", "disagreements"),
    [
        (REPLACED_BESIDE, ("policy_enforced", "run_statement"), []),
        (REPLACED_LEFT_OUT, ("self_attested", "other_records_not_given"), None),
        (REPLACED_DIFFERENTLY, ("policy_enforced", "run_statement"), ["carried_stage_differs"]),
    ],
)
def test_a_record_a_later_upload_replaced_is_required_and_may_differ_without_failing_the_record(
    name: str, trust: tuple[str, str], disagreements: list[str] | None
) -> None:
    (row,) = _rows(name)
    assert (row.record_check, row.run_problems, row.trust_level, row.trust_level_reason) == ("checked", (), *trust)
    (reading,) = inputs(name).runs[0].records
    assert reading.report is not None and reading.report.unit_records is not None
    assert [each.reason for each in reading.report.unit_records.disagreements] == (disagreements or [])
    # A replaced upload is held to the record that counts, never the other way round, whatever the digests sort to.
    unit_records = reading.report.unit_records
    counting = {each.digest for each in unit_records.compared if each.counts_at_a_stage}
    assert all(
        each.record not in counting
        for each in unit_records.disagreements
        if each.reason in (UnitRecordsProblem.evidence_entry_missing, UnitRecordsProblem.evidence_entry_differs)
    )


def test_a_package_that_holds_a_file_that_is_no_record_under_the_digest_of_its_bytes_leaves_the_record_unchecked() -> (
    None
):
    (row,) = _rows(NOT_A_RECORD_FILE)
    assert row.record_check == "run_not_checked" and row.trust_level == NOT_ASSIGNED
    assert row.run_problems == ("other_record_wrong_file_in_the_package",)
