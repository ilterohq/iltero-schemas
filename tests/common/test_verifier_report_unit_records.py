"""A verifier required to compare every record the run statement accepts for the unit says which it was not given, and a
record is policy_enforced only when none is missing and no file given for one is another record."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from iltero_schemas.models.common.report_trust import StatementFinding
from iltero_schemas.models.common.report_trust_agreement import trust_level_problem
from iltero_schemas.models.common.report_unit_records import MAX_UNIT_RECORDS
from iltero_schemas.models.common.verification import VerificationReport
from iltero_schemas.vectors.vector_reports import (
    REPORT_VECTORS,
    REPORT_VERIFIED_AT,
    REPORT_VERIFIER_VERSION,
    report_source,
    vector_report,
)
from iltero_schemas.verifier import verification_report
from iltero_schemas.verifier.report import _trust_level
from iltero_schemas.verifier.unit_records import record_digest_of
from tests.common.population_inputs import inputs
from tests.server_runs import verify_es256

_PREFIX = "image/verification_report_tracked_run_deploy_"
COMPLETE = _PREFIX + "with_every_accepted_record_of_its_unit_given.json"
MISSING_ONE = _PREFIX + "with_an_accepted_record_of_its_unit_not_given.json"
MORE_THAN_READ = _PREFIX + "with_more_accepted_records_of_its_unit_than_a_verifier_reads.json"
MISSING_BOTH = _PREFIX + "with_no_other_accepted_record_of_its_unit_given.json"
WRONG_FILE = _PREFIX + "with_a_wrong_file_given_for_an_accepted_record.json"
NOT_REQUIRED = _PREFIX + "without_requiring_every_accepted_record_of_its_unit.json"
DISAGREEING_AND_MISSING = _PREFIX + "disagreeing_and_missing_an_accepted_record.json"
LOCAL = "image/verification_report_local_run_deploy_requiring_every_accepted_record_with_no_run_statement.json"


def _read(name: str) -> VerificationReport:
    return vector_report("image", REPORT_VECTORS[name], verify_es256)


def _arguments(name: str, **changes: Any) -> dict[str, Any]:
    given = report_source("image", REPORT_VECTORS[name])
    arguments: dict[str, Any] = {
        "other_records": given.other_records,
        "every_accepted_record_required": given.every_accepted_record_required,
        "records_given_with_a_wrong_file": given.records_given_with_a_wrong_file,
        "records_not_read": given.records_not_read,
        "reader_checks_hold": True,
        "unpackaged_paths": given.unpackaged_paths,
        "statement": given.statement,
        "signing_keys_file": given.signing_keys_file,
        "signature_check": verify_es256,
        "verifier_version": REPORT_VERIFIER_VERSION,
        "verified_at": REPORT_VERIFIED_AT,
    }
    return {**arguments, **changes}


def test_a_report_given_every_accepted_record_it_required_names_none_missing_and_is_policy_enforced() -> None:
    report = _read(COMPLETE)
    assert report.unit_records is not None
    assert report.unit_records.accepted_records_not_given == []
    assert report.unit_records.accepted_records_with_a_wrong_file == []
    assert (report.trust_level.level, report.trust_level.reason) == ("policy_enforced", "run_statement")


def test_a_record_not_given_names_the_records_by_stage_and_withholds_policy_enforced() -> None:
    both = _read(MISSING_BOTH)
    assert both.unit_records is not None and both.unit_records.accepted_records_not_given is not None
    assert [each.stage.value for each in both.unit_records.accepted_records_not_given] == ["pre_deploy", "post_deploy"]
    assert [(each.under_verification, each.counts_at_a_stage) for each in both.unit_records.compared] == [(True, True)]
    one = _read(MISSING_ONE)
    assert one.unit_records is not None and one.unit_records.accepted_records_not_given is not None
    assert [each.stage.value for each in one.unit_records.accepted_records_not_given] == ["post_deploy"]
    for report in (both, one):
        assert (report.trust_level.level, report.trust_level.reason) == ("self_attested", "other_records_not_given")


def test_the_records_not_given_are_sorted_by_stage_then_digest_whatever_the_order_the_statement_lists_them_in() -> None:
    report = _read(DISAGREEING_AND_MISSING)
    assert report.unit_records is not None and report.unit_records.accepted_records_not_given is not None
    listed = report.unit_records.accepted_records_not_given
    stages = [each.stage.value for each in listed]
    assert stages == sorted(stages, key=["plan", "pre_deploy", "post_deploy", "post_verify"].index)


def test_a_report_not_required_to_compare_every_accepted_record_says_so_with_null_lists_and_keeps_its_trust_level() -> (
    None
):
    report = _read(NOT_REQUIRED)
    assert report.unit_records is not None
    assert report.unit_records.accepted_records_not_given is None
    assert report.unit_records.accepted_records_with_a_wrong_file is None
    assert (report.trust_level.level, report.trust_level.reason) == ("policy_enforced", "run_statement")


def test_a_report_with_no_run_statement_that_verified_has_no_unit_records_whatever_it_required() -> None:
    report = _read(LOCAL)
    assert report.unit_records is None
    assert report.trust_level.reason == "run_opened_locally"


def test_a_file_given_for_an_accepted_record_that_is_not_that_record_gives_its_own_reason_and_is_named() -> None:
    report = _read(WRONG_FILE)
    assert report.unit_records is not None and report.unit_records.accepted_records_with_a_wrong_file is not None
    assert [each.stage.value for each in report.unit_records.accepted_records_with_a_wrong_file] == ["post_deploy"]
    assert report.unit_records.accepted_records_not_given == []
    assert (report.trust_level.level, report.trust_level.reason) == ("self_attested", "other_record_wrong_file")
    assert report.trust_level.reason != "integrity_failed"


def test_a_higher_reason_wins_and_the_list_of_records_not_given_is_still_filled() -> None:
    report = _read(DISAGREEING_AND_MISSING)
    assert report.trust_level.reason == "records_of_the_unit_disagree"
    assert report.unit_records is not None and report.unit_records.some_accepted_record_is_not_given


def test_a_file_given_for_a_record_the_statement_does_not_accept_for_the_unit_is_refused() -> None:
    with pytest.raises(RuntimeError, match="does not list as accepted for the unit"):
        given = report_source("image", REPORT_VECTORS[COMPLETE])
        verification_report(
            given.record, given.files, **_arguments(COMPLETE, records_given_with_a_wrong_file=("sha256:" + "a" * 64,))
        )


def test_every_accepted_record_required_has_no_default() -> None:
    given = report_source("image", REPORT_VECTORS[COMPLETE])
    arguments = _arguments(COMPLETE)
    del arguments["every_accepted_record_required"]
    with pytest.raises(TypeError, match="every_accepted_record_required"):
        verification_report(given.record, given.files, **arguments)


def test_a_verifier_not_required_to_compare_every_record_is_given_no_wrong_file_or_unread_record() -> None:
    _refused(WRONG_FILE, "only when every accepted record is required", every_accepted_record_required=False)
    _refused(MORE_THAN_READ, "only when every accepted record is required", every_accepted_record_required=False)


def test_records_not_given_come_after_runtime_files_not_given_and_a_wrong_file_comes_before_it() -> None:
    car = report_source("image", REPORT_VECTORS[COMPLETE]).record
    not_given = _read(MISSING_ONE)
    wrong = _read(WRONG_FILE)
    assert not_given.run_statement is not None and wrong.run_statement is not None
    level = _trust_level(car, True, "runtime_files_not_given", not_given.run_statement, not_given.unit_records)
    assert level.reason == "runtime_files_not_given"
    level = _trust_level(car, True, "runtime_files_not_given", wrong.run_statement, wrong.unit_records)
    assert level.reason == "other_record_wrong_file"
    level = _trust_level(car, False, None, not_given.run_statement, not_given.unit_records)
    assert level.reason == "integrity_failed"


def test_a_statement_with_a_problem_never_gives_other_record_wrong_file() -> None:
    report = _read(WRONG_FILE)
    assert report.run_statement is not None
    with_problem = report.run_statement.model_copy(
        update={"problems": [StatementFinding(reason="another_run", sentence="Another run.")]}
    )
    results = {name: (result.state, result.reason) for name, result in report.properties}
    message = trust_level_problem(report.trust_level, report.trust_root, with_problem, results)
    assert message == "a run statement with a problem gives a trust level whose reason says so"


def test_a_record_with_a_wrong_given_file_is_one_an_audit_package_lists_as_having_a_problem() -> None:
    (checked,) = inputs("a_deployed_run").runs[0].records
    wrong = replace(checked, report=_read(WRONG_FILE))
    assert wrong.has_a_problem == "other_record_wrong_file"
    assert wrong.claims is None


def test_a_record_whose_package_holds_every_accepted_record_of_its_unit_is_policy_enforced() -> None:
    (checked,) = inputs("a_deployed_run").runs[0].records
    assert checked.report is not None
    assert (checked.report.trust_level.level, checked.report.trust_level.reason) == (
        "policy_enforced",
        "run_statement",
    )
    assert checked.has_a_problem is None and checked.claims is not None


def _refused(name: str, message: str, **changes: Any) -> None:
    given = report_source("image", REPORT_VECTORS[name])
    with pytest.raises(RuntimeError, match=message):
        verification_report(given.record, given.files, **_arguments(name, **changes))


def test_a_record_left_unread_that_the_statement_does_not_accept_for_the_unit_is_refused() -> None:
    _refused(COMPLETE, "is not one the run statement lists as accepted", records_not_read=("sha256:" + "a" * 64,))


def test_a_record_that_is_compared_and_also_given_a_wrong_file_is_refused() -> None:
    given = report_source("image", REPORT_VECTORS[COMPLETE])
    compared = record_digest_of(given.other_records[0])
    _refused(COMPLETE, "a record given a wrong file is not also compared", records_given_with_a_wrong_file=(compared,))


def test_a_record_left_unread_that_is_also_compared_is_refused() -> None:
    given = report_source("image", REPORT_VECTORS[COMPLETE])
    compared = record_digest_of(given.other_records[0])
    _refused(COMPLETE, "a record left unread is not also compared", records_not_read=(compared,))


def test_a_record_left_unread_that_is_also_given_a_wrong_file_is_refused() -> None:
    report = _read(MISSING_ONE)
    assert report.unit_records is not None and report.unit_records.accepted_records_not_given
    missing = report.unit_records.accepted_records_not_given[0].digest
    _refused(
        MISSING_ONE,
        "a record left unread is not also given a wrong file",
        records_given_with_a_wrong_file=(missing,),
        records_not_read=(missing,),
    )


def test_the_record_under_verification_given_a_wrong_file_is_refused() -> None:
    given = report_source("image", REPORT_VECTORS[COMPLETE])
    _refused(COMPLETE, "is not compared with itself", records_given_with_a_wrong_file=(record_digest_of(given.record),))


def test_the_record_under_verification_left_unread_is_refused() -> None:
    given = report_source("image", REPORT_VECTORS[COMPLETE])
    _refused(COMPLETE, "is not compared with itself", records_not_read=(record_digest_of(given.record),))


def test_more_accepted_records_than_a_verifier_reads_name_the_ones_left_unread() -> None:
    report = _read(MORE_THAN_READ)
    assert report.unit_records is not None
    assert len(report.unit_records.compared) == MAX_UNIT_RECORDS + 1
    assert report.unit_records.accepted_records_not_given == []
    assert len(report.unit_records.accepted_records_not_read or []) == 3
    assert (report.trust_level.level, report.trust_level.reason) == ("self_attested", "other_records_not_given")
