"""What a reader found in an audit package: a record reading has a reason it was not checked exactly when it has no
report."""

from __future__ import annotations

from dataclasses import replace

import pytest

from iltero_schemas.audit_package import RunProblem
from iltero_schemas.models.common.report_trust import WITH_A_PROBLEM_REASONS, AssignedTrustLevel
from tests.common.population_inputs import inputs

CHECKED = "a_deployed_run"
FAILED = "a_record_that_fails_its_integrity_check_with_its_cited_files_held"
UNREAD = "a_record_that_cannot_be_read"


def test_a_record_reading_without_a_report_names_why_it_was_not_checked() -> None:
    (record,) = inputs(CHECKED).runs[0].records
    with pytest.raises(RuntimeError, match="reason it was not checked exactly when it has no report"):
        replace(record, report=None, not_checked_because=None)


def test_a_record_reading_with_a_report_names_no_reason_it_was_not_checked() -> None:
    (record,) = inputs(CHECKED).runs[0].records
    with pytest.raises(RuntimeError, match="reason it was not checked exactly when it has no report"):
        replace(record, not_checked_because="record_not_read")


def test_a_record_states_its_claims_only_when_it_was_checked_and_had_no_problem() -> None:
    (checked,) = inputs(CHECKED).runs[0].records
    (failed,) = inputs(FAILED).runs[0].records
    (unread,) = inputs(UNREAD).runs[0].records
    assert checked.claims is checked.car and checked.has_a_problem is None
    assert failed.claims is None and failed.has_a_problem == "integrity_failed"
    assert unread.claims is None and unread.has_a_problem is None


def test_a_record_whose_bundle_key_is_not_held_has_a_problem_and_states_no_claims() -> None:
    (checked,) = inputs(CHECKED).runs[0].records
    assert checked.report is not None
    level = AssignedTrustLevel(level="self_attested", reason="signing_key_not_held")
    record = replace(checked, report=checked.report.model_copy(update={"trust_level": level}))
    assert record.has_a_problem == "signing_key_not_held" and record.claims is None


def test_the_reasons_of_a_record_that_has_a_problem_are_the_verifiers_reasons_with_a_problem() -> None:
    assert WITH_A_PROBLEM_REASONS == {
        "run_statement_does_not_hold",
        "refused_by_server",
        "not_checked_by_the_server",
        "integrity_failed",
        "records_of_the_unit_disagree",
        "other_record_wrong_file",
        "run_statement_key_not_held",
    }


def test_a_run_with_a_problem_or_without_a_verified_statement_has_no_record_with_a_report() -> None:
    run = inputs(CHECKED).runs[0]
    assert run.relied_on
    with pytest.raises(
        RuntimeError, match="no record of a run whose statement or folder is not relied on has a report"
    ):
        replace(run, problems=(RunProblem("file_cited_by_no_record", "a file no record cites"),))
    with pytest.raises(
        RuntimeError, match="no record of a run whose statement or folder is not relied on has a report"
    ):
        replace(run, statement=None)


def test_a_run_with_a_problem_may_have_records_without_a_report() -> None:
    run = inputs("a_run_of_another_server").runs[0]
    assert not run.relied_on and all(record.report is None for record in run.records)


def test_a_run_reading_has_one_record_reading_for_each_unit_folder_of_the_run() -> None:
    run = inputs(CHECKED).runs[0]
    with pytest.raises(RuntimeError, match="one record reading for each unit folder of the run"):
        replace(run, records=())
    with pytest.raises(RuntimeError, match="one record reading for each unit folder of the run"):
        replace(run, records=(replace(run.records[0], unit="another-unit"),))


def test_a_run_reading_never_has_both_a_verified_statement_and_the_reason_it_was_refused() -> None:
    run = inputs(CHECKED).runs[0]
    with pytest.raises(RuntimeError, match="never both"):
        replace(run, statement_refusal="not_json")
