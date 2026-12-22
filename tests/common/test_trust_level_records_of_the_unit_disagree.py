"""Records of one unit and run that disagree give the record the trust level reason records_of_the_unit_disagree,
unless a reason that already says the record itself does not hold applies."""

from __future__ import annotations

from dataclasses import replace

import pytest

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.report_trust import TRUST_LEVEL_RESULTS, WITH_A_PROBLEM_REASONS
from iltero_schemas.models.common.report_unit_records import (
    ComparedRecord,
    UnitRecordDisagreement,
    UnitRecordsFinding,
    UnitRecordsProblem,
)
from iltero_schemas.models.common.verification import VerificationReport
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.vector_reports import (
    REPORT_VECTORS,
    REPORT_VERIFIED_AT,
    REPORT_VERIFIER_VERSION,
    report_source,
    vector_report,
)
from iltero_schemas.verifier import verification_report
from iltero_schemas.verifier.report import _trust_level
from tests.common.population_inputs import inputs
from tests.server_runs import verify_es256

DISAGREE = "records_of_the_unit_disagree"
LOCAL_IMAGE = "image/verification_report_local_run_deploy_with_an_earlier_record_whose_project_directory_differs.json"
TRACKED_IMAGE = (
    "image/verification_report_tracked_run_deploy_with_an_earlier_record_that_holds_a_stage_differently.json"
)
LISTED_IMAGE = "image/verification_report_tracked_run_deploy_disagreeing_with_a_record_its_run_statement_lists.json"
IMAGE_WITHOUT_STATEMENT = (
    "image/verification_report_tracked_run_deploy_without_its_run_statement_with_an_earlier_record_that_differs.json"
)
IAC_WITHOUT_FILES = (
    "iac/verification_report_local_run_runtime_check_without_its_evaluation_files_with_a_record_that_differs.json"
)
IAC_STATEMENT_DOES_NOT_HOLD = "iac/verification_report_run_statement_that_does_not_hold_with_a_record_that_differs.json"
TRACKED_AGREEING = "image/verification_report_tracked_run_deploy_with_the_records_written_after_its_earlier_stages.json"
RUNTIME_CHECK = "iac/verification_report_local_run_runtime_check_without_its_evaluation_files.json"


def _read(name: str) -> VerificationReport:
    return VerificationReport.model_validate_json((VECTORS / "reports" / name).read_bytes())


def test_the_reason_is_one_a_verifier_assigns_and_one_that_is_a_problem() -> None:
    assert ("self_attested", DISAGREE) in TRUST_LEVEL_RESULTS
    assert DISAGREE in WITH_A_PROBLEM_REASONS


@pytest.mark.parametrize(
    "name",
    [LOCAL_IMAGE, LISTED_IMAGE, IMAGE_WITHOUT_STATEMENT, IAC_WITHOUT_FILES],
    ids=["a local run", "a record the statement lists", "no statement given", "runtime files not given"],
)
def test_records_that_disagree_give_a_self_attested_record_the_reason_whatever_else_would_have_been_its_reason(
    name: str,
) -> None:
    level = _read(name).trust_level
    assert (level.level, level.reason) == ("self_attested", DISAGREE)


def test_a_disagreement_with_a_record_the_statement_does_not_list_is_a_finding_only() -> None:
    report = _read(TRACKED_IMAGE)
    assert report.unit_records is not None and report.unit_records.disagreements
    assert (report.trust_level.level, report.trust_level.reason) == ("policy_enforced", "run_statement")


def test_a_record_downgraded_for_a_record_the_statement_lists_leaves_its_policy_results_with_the_pipeline() -> None:
    report = _read(LISTED_IMAGE)
    assert report.run_statement is not None and report.run_statement.settings is None
    assert report.properties.policy_results.reason == "decided_by_the_pipeline"


def _finding(*, listed: tuple[bool, bool], disagreeing: tuple[str, str]) -> UnitRecordsFinding:
    digests = ["sha256:" + character * 64 for character in "abc"]
    compared = [
        ComparedRecord(digest=digests[0], under_verification=True, listed_by_the_run_statement=listed[0]),
        ComparedRecord(digest=digests[1], under_verification=False, listed_by_the_run_statement=listed[1]),
        ComparedRecord(digest=digests[2], under_verification=False, listed_by_the_run_statement=False),
    ]
    named = {"a": digests[0], "b": digests[1], "c": digests[2]}
    disagreement = UnitRecordDisagreement(
        reason=UnitRecordsProblem.fixed_part_differs,
        stage=Stage.PLAN,
        part="unit",
        record=named[disagreeing[0]],
        reference=named[disagreeing[1]],
        affected=1,
        reference_counts=False,
        sentence="Records differ.",
    )
    return UnitRecordsFinding(compared=compared, disagreements=[disagreement])


@pytest.mark.parametrize(
    ("verified", "listed", "disagreeing", "fails"),
    [
        (False, (False, False), ("a", "b"), True),
        (False, (False, False), ("b", "a"), True),
        (False, (False, False), ("b", "c"), False),
        (True, (True, True), ("a", "b"), True),
        (True, (True, True), ("b", "a"), True),
        (True, (True, False), ("a", "c"), False),
        (True, (True, False), ("a", "b"), False),
        (True, (True, True), ("b", "c"), False),
    ],
)
def test_a_disagreement_fails_the_record_by_the_rule_for_a_statement_that_verified_or_none(
    verified: bool, listed: tuple[bool, bool], disagreeing: tuple[str, str], fails: bool
) -> None:
    assert _finding(listed=listed, disagreeing=disagreeing).fails_the_record(verified) is fails


def test_a_statement_that_does_not_hold_keeps_its_own_reason_beside_records_that_disagree() -> None:
    report = _read(IAC_STATEMENT_DOES_NOT_HOLD)
    assert report.unit_records is not None and report.unit_records.disagreements
    assert report.trust_level.reason == "run_statement_does_not_hold"


def test_records_that_agree_leave_the_trust_level_as_it_was() -> None:
    report = _read(TRACKED_AGREEING)
    assert report.unit_records is not None and report.unit_records.disagreements == []
    assert (report.trust_level.level, report.trust_level.reason) == ("policy_enforced", "run_statement")


def test_a_record_whose_integrity_failed_keeps_that_reason_beside_records_that_disagree() -> None:
    given = report_source("image", {"record": {"vector": "image/tracked_run_deploy_rolled_out.json"}})
    other = report_source("image", REPORT_VECTORS[TRACKED_IMAGE]).other_records
    report = verification_report(
        given.record,
        given.files,
        other_records=other,
        reader_checks_hold=False,
        unpackaged_paths=None,
        statement=None,
        iltero=given.iltero,
        operator=None,
        signature_check=verify_es256,
        verifier_version=REPORT_VERIFIER_VERSION,
        verified_at=REPORT_VERIFIED_AT,
    ).report
    assert report.unit_records is not None and report.unit_records.disagreements
    assert report.trust_level.reason == "integrity_failed"


def test_a_statement_that_refuses_the_record_keeps_that_reason_beside_records_that_disagree() -> None:
    refused = vector_report(
        "iac", {"record": {"run_statement_case": "iac/statement_listing_the_record_as_refused"}}, verify_es256
    )
    disagreeing = _read(TRACKED_IMAGE).unit_records
    car = report_source("iac", {"record": {"vector": "iac/local_run_runtime_check.json"}}).record
    level = _trust_level(car, True, False, refused.run_statement, disagreeing)
    assert (level.level, level.reason) == ("self_attested", "refused_by_server")


def test_a_statement_that_says_the_server_did_not_check_the_record_keeps_that_reason_beside_a_disagreement() -> None:
    not_checked = vector_report(
        "iac", {"record": {"run_statement_case": "iac/statement_listing_the_record_as_not_checked"}}, verify_es256
    )
    assert not_checked.run_statement is not None
    disagreeing = _read(LOCAL_IMAGE).unit_records
    car = report_source("iac", {"record": {"vector": "iac/local_run_runtime_check.json"}}).record
    level = _trust_level(car, True, False, not_checked.run_statement, disagreeing)
    assert (level.level, level.reason) == ("self_attested", "not_checked_by_the_server")


def test_a_record_with_this_reason_is_one_an_audit_package_lists_as_having_a_problem() -> None:
    (checked,) = inputs("a_deployed_run").runs[0].records
    disagreeing = replace(checked, report=_read(LOCAL_IMAGE))
    assert disagreeing.has_a_problem == DISAGREE
    assert disagreeing.claims is None
