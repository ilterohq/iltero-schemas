"""The verification report the verifier writes: the trust level and its reason, the trust root, what reading the run
statement found, the stages' trust data, and how a run statement upgrades or fails each property."""

from __future__ import annotations

import json
import re
from dataclasses import replace
from typing import Any

import pytest

from iltero_schemas.canonical import digest
from iltero_schemas.change_types.common.kept_file_problems import KeptFileFindings, kept_file_problems
from iltero_schemas.display.words import DISPLAY_WORDS, result_sentence
from iltero_schemas.models.common.base import API_VERSION
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.fields import MOST_STAGES_OF_AN_ACTIVITY, RUN_STAGES
from iltero_schemas.models.common.numbered_files import ABSENT, FileNotGiven
from iltero_schemas.models.common.run_statement import RunClosePredicate
from iltero_schemas.models.common.run_statement_subjects import StatementSubject
from iltero_schemas.models.common.verification import RESULT_DETAIL_MAX_LENGTH, RUN_STATEMENT, VerificationReport
from iltero_schemas.models.common.verification_results import PRE_DEPLOY_RESULT_ORDER
from iltero_schemas.models.iac.runtime_evaluation_files import EVALUATIONS_PER_FILE
from iltero_schemas.statement import RecordComparison, RunStatementError, StatementDifference, run_statement_payload
from iltero_schemas.statement.reasons import (
    ASSERTIONS_OUTSIDE_THE_ACTIVITY_DIFFER,
    REQUIRED_RESULTS_LEFT_OUT_NOT_LISTED,
)
from iltero_schemas.trust import OPERATOR_TRUST_FILE_KIND, parse_operator_signing_keys, read_trust_file
from iltero_schemas.trust.keys import KEY_ID_PATTERN, MAX_SERVER_NAME_LENGTH, KeyNotHeldError
from iltero_schemas.trust.operator import (
    MAX_OPERATOR_NAME_LENGTH,
    ListedIn,
    OperatorSigningKeys,
    TrustedKey,
    trusted_keys,
)
from iltero_schemas.vectors.vector_reports import (
    REPORT_VERIFIED_AT,
    REPORT_VERIFIER_VERSION,
    ReportSource,
    report_source,
    vector_report,
)
from iltero_schemas.vectors.vector_signing_keys import (
    VECTOR_SIGNING_KEYS_FILE,
    active_key_entry,
)
from iltero_schemas.verifier import VerificationReportWithProblems, verification_report
from iltero_schemas.verifier.record_results import SERVED_EXCEPTION_RELIED_ON
from iltero_schemas.verifier.report import _bundle_signature, _clause, _trust_level
from iltero_schemas.verifier.statement_results import failed_by_differences
from tests.iac.runtime_records import local_record_of_many_evaluations
from tests.server_runs import verify_es256
from tests.statements import Signer, record_of, statement_parts

DEPLOYED = {"every_accepted_record_required": False, "record": {"vector": "iac/tracked_run_deployed.json"}}
WITH_ITS_STATEMENT = {**DEPLOYED, "run_statement": {"vector": "iac/tracked_run_deployed.json"}}
OPERATOR = "Test Operator"
OPERATOR_SERVER = "operator.test.example"
OPERATOR_KEY_ID = "operator-run-statements"


def _verified(given: ReportSource, **changes: Any) -> VerificationReportWithProblems:
    arguments: dict[str, Any] = {
        "reader_checks_hold": True,
        "unpackaged_paths": given.unpackaged_paths,
        "statement": given.statement,
        "iltero": given.iltero,
        "operator": given.operator,
        "other_records": given.other_records,
        "every_accepted_record_required": given.every_accepted_record_required,
        "records_given_with_a_wrong_file": given.records_given_with_a_wrong_file,
        "records_not_read": given.records_not_read,
        "signature_check": verify_es256,
        "verifier_version": REPORT_VERIFIER_VERSION,
        "verified_at": REPORT_VERIFIED_AT,
    }
    return verification_report(given.record, given.files, **{**arguments, **changes})


def _report(given: ReportSource, **changes: Any) -> VerificationReport:
    return _verified(given, **changes).report


def test_a_record_its_run_statement_holds_for_is_policy_enforced_and_names_its_signer() -> None:
    report = vector_report("iac", WITH_ITS_STATEMENT, verify_es256)
    assert (report.trust_level.level, report.trust_level.reason) == ("policy_enforced", "run_statement")
    assert report.trust_root is not None and report.run_statement is not None
    assert (report.trust_root.key_id, report.trust_root.listed_in, report.trust_root.operator) == (
        "dev-run-statements",
        "iltero",
        None,
    )
    assert report.trust_root.trust_data_digest == digest(VECTOR_SIGNING_KEYS_FILE.read_bytes())
    assert report.run_statement.digest is not None and report.run_statement.listed_as == "subject"


def test_a_report_shows_the_settings_of_a_run_statement_that_holds_for_the_record_and_of_no_other() -> None:
    held = vector_report("iac", WITH_ITS_STATEMENT, verify_es256)
    assert held.run_statement is not None and held.run_statement.settings is not None
    assert held.run_statement.settings.expected_stages
    for case in (
        {"every_accepted_record_required": False, "record": {"run_statement_case": "iac/statement_of_another_unit"}},
        {
            "every_accepted_record_required": False,
            "record": {"run_statement_case": "iac/statement_signed_with_a_revoked_key"},
        },
        {
            "every_accepted_record_required": False,
            "record": {"run_statement_case": "iac/statement_listing_the_record_as_refused"},
        },
    ):
        report = vector_report("iac", case, verify_es256)
        assert report.run_statement is not None and report.run_statement.settings is None
    assert vector_report("iac", DEPLOYED, verify_es256).run_statement is None


def test_the_source_identity_a_statement_holds_for_names_the_pipeline_definition_the_jobs_ran_from() -> None:
    held = vector_report("iac", WITH_ITS_STATEMENT, verify_es256).properties.source_identity
    assert (held.state, held.reason) == ("verified", "run_statement")
    assert held.detail is not None and held.detail.endswith(
        "the pipeline definition the CI system's identity token named for each job: "
        "example/payments/.github/workflows/deploy.yml at refs/heads/main "
        "(commit c84e7a1000000000000000000000000000000000)"
    )
    unread = vector_report("iac", DEPLOYED, verify_es256).properties.source_identity
    assert unread.detail is None


def test_a_tracked_run_read_with_no_statement_is_self_attested_and_names_no_trust_root() -> None:
    report = vector_report("iac", DEPLOYED, verify_es256)
    assert (report.trust_level.level, report.trust_level.reason) == ("self_attested", "no_statement_given")
    assert report.trust_root is None and report.run_statement is None


def test_a_local_run_is_self_attested_as_opened_locally() -> None:
    report = vector_report(
        "iac", {"every_accepted_record_required": False, "record": {"vector": "iac/local_run.json"}}, verify_es256
    )
    assert (report.trust_level.level, report.trust_level.reason) == ("self_attested", "run_opened_locally")


def test_a_statement_that_does_not_verify_is_a_problem_and_never_a_lower_level_alone() -> None:
    case = {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/statement_signed_with_a_revoked_key"},
    }
    report = vector_report("iac", case, verify_es256)
    assert report.trust_level.reason == "run_statement_does_not_hold" and report.trust_root is None
    assert report.run_statement is not None and report.run_statement.digest is None
    assert [problem.reason for problem in report.run_statement.problems] == ["key_revoked"]


def test_a_statement_that_does_not_hold_for_the_record_lists_each_difference_as_a_problem() -> None:
    case = {"every_accepted_record_required": False, "record": {"run_statement_case": "iac/statement_of_another_unit"}}
    report = vector_report("iac", case, verify_es256)
    assert report.trust_level.reason == "run_statement_does_not_hold" and report.trust_root is not None
    assert report.run_statement is not None
    assert [problem.reason for problem in report.run_statement.problems] == ["another_unit", "record_not_listed"]


def test_a_record_the_server_refused_fails_its_integrity_and_lists_no_refusal_as_a_problem() -> None:
    case = {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/statement_listing_the_record_as_refused"},
    }
    report = vector_report("iac", case, verify_es256)
    assert report.trust_level.reason == "refused_by_server"
    assert (report.properties.integrity.state, report.properties.integrity.reason) == ("failed", "refused_by_server")
    assert report.run_statement is not None and report.run_statement.problems == []


def test_a_record_the_server_could_not_check_is_self_attested_and_its_statement_says_why() -> None:
    case = {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/statement_listing_the_record_as_not_checked"},
    }
    report = vector_report("iac", case, verify_es256)
    assert (report.trust_level.level, report.trust_level.reason) == ("self_attested", "not_checked_by_the_server")
    assert report.run_statement is not None and report.run_statement.listed_as == "not_checked"
    assert report.run_statement.run is not None and report.run_statement.run.records_not_checked == 1
    problem = next(each for each in report.run_statement.problems if each.reason == "record_not_checked_by_the_server")
    assert (
        problem.sentence == "the run statement lists this record as received but not checked: its check did not finish"
    )
    assert all(
        note.reason != "record_may_have_been_refused_for_the_upload_budget" for note in report.run_statement.notes
    )


def test_bytes_that_are_not_a_run_statement_are_refused_and_give_no_report() -> None:
    with pytest.raises(RunStatementError) as refused:
        _report(report_source("iac", DEPLOYED), statement=b"not a run statement")
    assert refused.value.reason == "not_json"


def test_a_record_whose_reader_checks_failed_decides_nothing_whatever_its_statement_says() -> None:
    report = _report(report_source("iac", WITH_ITS_STATEMENT), reader_checks_hold=False)
    assert report.trust_level.reason == "integrity_failed" and report.trust_root is not None
    assert (report.properties.integrity.state, report.properties.integrity.reason) == ("failed", "file_digests")
    assert {(result.state, result.reason) for name, result in report.properties if name != "integrity"} == {
        ("could_not_decide", "integrity_failed")
    }


LOCAL_RUNTIME_CHECK = {
    "every_accepted_record_required": False,
    "record": {"vector": "iac/local_run_runtime_check.json"},
}
TRACKED_RUNTIME_CHECK = {
    "every_accepted_record_required": False,
    "record": {"vector": "iac/tracked_run_runtime_check.json"},
    "run_statement": {"vector": "iac/tracked_run_runtime_check.json"},
}


def test_a_record_whose_evaluation_files_are_not_given_is_not_decided_and_says_files_are_not_given() -> None:
    report = vector_report("iac", {**LOCAL_RUNTIME_CHECK, "without_evaluation_files": True}, verify_es256)
    assert (report.trust_level.level, report.trust_level.reason) == ("self_attested", "runtime_files_not_given")
    assert {(result.state, result.reason) for _, result in report.properties} == {
        ("could_not_decide", "runtime_files_not_given")
    }
    for name, result in report.properties:
        sentence = result_sentence(DISPLAY_WORDS, name, result.state, result.reason).text
        assert "digest" not in sentence and "not given" in sentence


def test_a_runtime_record_without_its_resolution_files_is_not_verified_and_says_files_are_not_given() -> None:
    report = vector_report("iac", {**TRACKED_RUNTIME_CHECK, "without_resolution_files": True}, verify_es256)
    assert report.run_statement is not None and report.run_statement.problems == []
    assert (report.trust_level.level, report.trust_level.reason) == ("self_attested", "runtime_files_not_given")
    assert (report.properties.integrity.state, report.properties.integrity.reason) == (
        "could_not_decide",
        "runtime_files_not_given",
    )


def test_a_run_statement_never_lifts_a_record_whose_evaluation_files_are_not_given() -> None:
    report = vector_report("iac", {**TRACKED_RUNTIME_CHECK, "without_evaluation_files": True}, verify_es256)
    assert report.run_statement is not None and report.run_statement.problems == []
    assert (report.trust_level.level, report.trust_level.reason) == ("self_attested", "runtime_files_not_given")
    assert (report.properties.integrity.state, report.properties.integrity.reason) == (
        "could_not_decide",
        "runtime_files_not_given",
    )


def test_a_record_whose_evaluation_file_changed_fails_its_integrity_as_a_digest_that_does_not_match() -> None:
    given = report_source("iac", LOCAL_RUNTIME_CHECK)
    changed = {key: value + b" " for key, value in given.files.evaluation_files.items()}
    report = _report(replace(given, files=replace(given.files, evaluation_files=changed)))
    assert report.trust_level.reason == "integrity_failed"
    assert (report.properties.integrity.state, report.properties.integrity.reason) == ("failed", "file_digests")


def test_an_evaluation_file_not_given_beside_another_kind_of_problem_is_a_failure() -> None:
    given = report_source("iac", LOCAL_RUNTIME_CHECK)
    files = replace(given.files, evaluation_files={}, scanner_check_mappings={})
    report = _report(replace(given, files=files))
    assert report.trust_level.reason == "integrity_failed"
    assert (report.properties.integrity.state, report.properties.integrity.reason) == ("failed", "file_digests")


def test_a_record_whose_own_checks_failed_is_a_failure_even_when_its_files_are_only_not_given() -> None:
    given = report_source("iac", {**LOCAL_RUNTIME_CHECK, "without_evaluation_files": True})
    report = _report(given, reader_checks_hold=False)
    assert report.trust_level.reason == "integrity_failed"


def test_the_report_comes_with_the_kept_file_problems_it_found_and_none_for_a_record_that_holds() -> None:
    given = report_source("iac", LOCAL_RUNTIME_CHECK)
    assert _verified(given).kept_file_problems == ()
    changed = {key: value + b" " for key, value in given.files.evaluation_files.items()}
    files = replace(given.files, evaluation_files=changed)
    verified = _verified(replace(given, files=files))
    assert verified.report.trust_level.reason == "integrity_failed"
    found = kept_file_problems(given.record, files, trusted_keys(given.iltero.keys, None), verify_es256)
    assert found and verified.kept_file_problems == tuple(found)


def test_a_failed_reader_check_is_never_listed_among_the_kept_file_problems() -> None:
    verified = _verified(report_source("iac", LOCAL_RUNTIME_CHECK), reader_checks_hold=False)
    assert verified.report.trust_level.reason == "integrity_failed"
    assert verified.kept_file_problems == ()


def test_the_kept_file_problems_name_each_evaluation_file_not_given() -> None:
    verified = _verified(report_source("iac", {**LOCAL_RUNTIME_CHECK, "without_evaluation_files": True}))
    assert verified.report.trust_level.reason == "runtime_files_not_given"
    assert verified.kept_file_problems
    assert all(isinstance(what, FileNotGiven) for _, what in verified.kept_file_problems)


def test_the_report_names_how_the_run_ended_from_its_statement() -> None:
    report = vector_report("iac", WITH_ITS_STATEMENT, verify_es256)
    assert report.run_statement is not None and report.run_statement.run is not None
    ended = report.run_statement.run
    assert (ended.ending, ended.unanswered_results, ended.stages_never_accepted, ended.documents_never_accepted) == (
        "abandoned",
        0,
        1,
        0,
    )


def test_the_report_names_the_upload_that_exceeded_the_run_upload_budget_from_its_statement() -> None:
    within = vector_report("iac", WITH_ITS_STATEMENT, verify_es256).run_statement
    assert within is not None and within.run is not None and within.run.upload_budget_exceeded is None
    case = {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "image/statement_naming_the_upload_that_exceeded_the_run_upload_budget"},
    }
    report = vector_report("image", case, verify_es256)
    assert report.trust_level.level == "policy_enforced"
    assert report.run_statement is not None and report.run_statement.run is not None
    exceeded = report.run_statement.run.upload_budget_exceeded
    assert exceeded is not None
    assert (exceeded.stage, exceeded.unit, exceeded.received_at) == ("plan", None, report.run_statement.run.ended_at)


def test_a_document_never_accepted_fails_the_stage_completeness_of_a_subject_and_leaves_its_trust_level() -> None:
    case = {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/statement_of_a_closed_run_naming_a_document_never_received"},
    }
    report = vector_report("iac", case, verify_es256)
    assert report.trust_level.level == "policy_enforced"
    assert report.run_statement is not None and report.run_statement.run is not None
    assert report.run_statement.run.documents_never_accepted == 1
    found = report.properties.stage_completeness
    assert (found.state, found.reason) == ("failed", "documents_never_accepted")
    assert found.detail is not None and found.detail.endswith(": 1 document never accepted")


def test_a_required_result_the_record_left_out_that_its_statement_does_not_list_fails_stage_completeness() -> None:
    sentence = "the post_verify stage left out required assertions that the run statement does not list as unanswered"
    difference = StatementDifference(REQUIRED_RESULTS_LEFT_OUT_NOT_LISTED, sentence)
    comparison = RecordComparison("sha256:" + "0" * 64, "subject", None, [difference], [], [])
    found = failed_by_differences(record_of()[0], comparison)
    assert list(found) == ["stage_completeness"]
    assert (
        found["stage_completeness"].state,
        found["stage_completeness"].reason,
        found["stage_completeness"].detail,
    ) == (
        "failed",
        "required_results_left_out_not_listed",
        sentence,
    )


@pytest.mark.parametrize(
    ("differences", "more"),
    [(2, "(and 1 more difference)"), (3, "(and 2 more differences)")],
    ids=["two differences", "three differences"],
)
def test_a_failure_counts_the_other_differences_that_fail_the_same_property(differences: int, more: str) -> None:
    sentence = "the post_verify stage left out required assertions that the run statement does not list as unanswered"
    listed = [StatementDifference(REQUIRED_RESULTS_LEFT_OUT_NOT_LISTED, sentence)] * differences
    comparison = RecordComparison("sha256:" + "0" * 64, "subject", None, listed, [], [])
    detail = failed_by_differences(record_of()[0], comparison)["stage_completeness"].detail
    assert detail == f"{sentence} {more}"


def test_assertions_the_record_lists_as_outside_the_activity_that_its_statement_does_not_fail_stage_completeness() -> (
    None
):
    sentence = "the plan stage lists other assertions as outside its activity than the run's settings"
    difference = StatementDifference(ASSERTIONS_OUTSIDE_THE_ACTIVITY_DIFFER, sentence)
    comparison = RecordComparison("sha256:" + "0" * 64, "subject", None, [difference], [], [])
    found = failed_by_differences(record_of()[0], comparison)
    assert list(found) == ["stage_completeness"]
    assert (found["stage_completeness"].state, found["stage_completeness"].reason) == (
        "failed",
        "assertions_outside_the_activity_differ",
    )


def test_the_report_shows_the_trust_data_each_stage_names() -> None:
    given = report_source("iac", DEPLOYED)
    report = _report(given)
    named = {stage: kept.execution.bundle for stage, kept in given.record.stages.items()}
    assert report.stage_trust_data_digests == {
        stage: None if bundle is None else bundle.trust_data_digest for stage, bundle in named.items()
    }


def test_an_earlier_copy_is_policy_enforced_with_its_note_and_leaves_its_later_stages_to_the_later_record() -> None:
    case = {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/statement_listing_the_record_as_an_earlier_accepted_copy"},
    }
    report = vector_report("iac", case, verify_es256)
    assert report.trust_level.level == "policy_enforced" and report.run_statement is not None
    assert [note.reason for note in report.run_statement.notes] == ["record_not_the_one_that_counts"]
    for found in (report.properties.stage_completeness, report.properties.check_after_deployment):
        assert (found.state, found.reason) == ("not_assessed", "later_record_holds_the_later_stages")
        assert found.detail is not None and report.run_statement.listed_as == "earlier_copy"


def test_a_final_record_missing_a_stage_is_never_verified_complete() -> None:
    report = vector_report("iac", WITH_ITS_STATEMENT, verify_es256)
    found = report.properties.stage_completeness
    assert (found.state, found.reason) == ("failed", "stage_not_reported")


def test_the_statement_of_another_run_names_no_run_end() -> None:
    report = vector_report(
        "iac",
        {"every_accepted_record_required": False, "record": {"run_statement_case": "iac/statement_of_another_run"}},
        verify_es256,
    )
    assert report.run_statement is not None and report.run_statement.digest is not None
    assert report.run_statement.run is None


def test_a_refused_record_names_the_list_the_stage_and_the_reason_the_server_signed() -> None:
    case = {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/statement_listing_the_record_as_refused"},
    }
    detail = vector_report("iac", case, verify_es256).properties.integrity.detail
    assert detail == (
        "the run statement lists this record among the records the server read and refused, at the post_deploy "
        "stage, for record_not_accepted"
    )


def test_a_failure_names_the_first_difference_and_how_many_more() -> None:
    case = {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/statement_whose_ci_job_ran_in_another_repository"},
    }
    detail = vector_report("iac", case, verify_es256).properties.source_identity.detail
    assert detail is not None and detail.endswith("(and 2 more differences)")


def test_an_exception_of_the_projects_own_comes_before_a_served_one_a_statement_covers() -> None:
    order = PRE_DEPLOY_RESULT_ORDER
    assert order.index(SERVED_EXCEPTION_RELIED_ON) < order.index(("claimed_by_record", "project_exception_relied_on"))
    assert order.index(("claimed_by_record", "project_exception_relied_on")) < order.index(RUN_STATEMENT)
    assert order.index(("claimed_by_record", "served_exception_approved_by_run_starter")) < order.index(RUN_STATEMENT)


def _operator_file(signer: Signer) -> bytes:
    entry = active_key_entry(
        signer.public_der,
        key_id=OPERATOR_KEY_ID,
        purpose="run_statement",
        server=OPERATOR_SERVER,
        valid_from="2026-01-01T00:00:00Z",
    )
    document = {
        "apiVersion": API_VERSION,
        "kind": OPERATOR_TRUST_FILE_KIND,
        "operator": OPERATOR,
        "server": OPERATOR_SERVER,
        "keys": [entry],
    }
    return json.dumps(document).encode("utf-8")


def test_a_statement_an_operators_key_signed_names_the_operator_and_its_file() -> None:
    signer = Signer()
    operator = parse_operator_signing_keys(_operator_file(signer))
    subjects, predicate = statement_parts()
    predicate["run"]["server"] = OPERATOR_SERVER
    payload = run_statement_payload(
        [StatementSubject.model_validate(subject) for subject in subjects], RunClosePredicate.model_validate(predicate)
    ).payload
    given = report_source("iac", DEPLOYED)
    report = _report(
        given,
        statement=signer.envelope(payload, key_id=OPERATOR_KEY_ID),
        iltero=read_trust_file(VECTOR_SIGNING_KEYS_FILE.read_bytes(), development=True),
        operator=operator,
    )
    assert report.trust_root is not None
    assert (report.trust_root.key_id, report.trust_root.listed_in, report.trust_root.operator) == (
        OPERATOR_KEY_ID,
        "operator",
        OPERATOR,
    )
    # The stages loaded the development server's bundle, so the operator's statement does not hold for the record.
    assert report.run_statement is not None and {p.reason for p in report.run_statement.problems} == {
        "bundle_of_another_server"
    }
    signature = report.properties.bundle_signature
    assert (signature.state, signature.reason) == ("failed", "bundle_of_another_server")


def test_the_report_names_each_part_the_statement_signs_that_the_record_keeps_no_copy_of() -> None:
    case = {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/statement_signing_parts_the_record_keeps_no_copy_of"},
    }
    report = vector_report("iac", case, verify_es256)
    assert report.run_statement is not None
    assert [(part.stage, part.part) for part in report.run_statement.not_compared] == [("pre_deploy", "approvals")]


def test_a_statement_that_did_not_verify_names_no_part_not_compared() -> None:
    case = {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/statement_signed_with_a_revoked_key"},
    }
    report = vector_report("iac", case, verify_es256)
    assert report.run_statement is not None and report.run_statement.not_compared == []


@pytest.mark.parametrize(
    "code",
    [
        "scanner_requirements_differ",
        "vulnerability_database_differs",
        "vulnerability_database_age_limit_differs",
        "scanner_pin_differs",
    ],
)
def test_other_scan_settings_than_the_run_statement_signs_fail_scanner_reports_only(code: str) -> None:
    sentence = (
        "the plan stage names a Trivy vulnerability database whose build time is not the one the run's settings name"
    )
    comparison = RecordComparison("sha256:" + "0" * 64, "subject", None, [StatementDifference(code, sentence)], [], [])
    found = failed_by_differences(record_of()[0], comparison)
    assert list(found) == ["scanner_reports"]
    assert (found["scanner_reports"].state, found["scanner_reports"].reason) == ("failed", code)


def test_the_report_names_how_many_units_the_run_was_held_to() -> None:
    held = vector_report("iac", WITH_ITS_STATEMENT, verify_es256).run_statement
    assert held is not None and held.run is not None and held.run.units == 1
    case = {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/statement_of_a_closed_run_that_received_no_upload"},
    }
    none = vector_report("iac", case, verify_es256).run_statement
    assert none is not None and none.run is not None
    assert (none.run.ending, none.run.units) == ("closed", 0)


def test_the_report_names_what_the_run_settings_do_with_an_exception_approved_by_the_run_starter() -> None:
    recorded = vector_report("iac", WITH_ITS_STATEMENT, verify_es256).run_statement
    assert recorded is not None and recorded.run is not None
    assert recorded.run.exceptions_approved_by_the_run_starter == "recorded"
    build = {
        "every_accepted_record_required": False,
        "record": {"vector": "image/tracked_run_build.json"},
        "run_statement": {"vector": "image/tracked_run_build.json"},
    }
    run = vector_report("image", build, verify_es256).run_statement
    assert run is not None and run.run is not None and run.run.exceptions_approved_by_the_run_starter is None


def test_a_run_statement_that_records_such_exceptions_names_the_relied_on_one_whose_approver_is_not_linked() -> None:
    case = "iac/statement_recording_an_approver_not_linked_to_the_run_starter"
    report = vector_report(
        "iac", {"every_accepted_record_required": False, "record": {"run_statement_case": case}}, verify_es256
    )
    assert report.trust_level.level == "policy_enforced"
    assert (report.properties.exceptions.state, report.properties.exceptions.reason) == (
        "claimed_by_record",
        "served_exception_approver_not_linked_to_run_starter",
    )


def test_a_run_statement_that_refuses_such_exceptions_fails_the_exceptions_of_a_record_whose_copy_holds_one() -> None:
    case = "iac/statement_refusing_run_starter_approvals_beside_a_copy_holding_one"
    report = vector_report(
        "iac", {"every_accepted_record_required": False, "record": {"run_statement_case": case}}, verify_es256
    )
    assert report.trust_level.level == "self_attested"
    assert (report.properties.exceptions.state, report.properties.exceptions.reason) == (
        "failed",
        "exception_the_settings_refuse_served",
    )
    assert report.run_statement is not None
    assert [problem.reason for problem in report.run_statement.problems] == ["exception_the_settings_refuse_served"]


def test_an_independent_approval_by_a_signed_starter_fails_approval_identity_and_leaves_the_record_self_attested() -> (
    None
):
    case = "iac/statement_naming_an_independent_approver_as_the_attempt_starter"
    report = vector_report(
        "iac", {"every_accepted_record_required": False, "record": {"run_statement_case": case}}, verify_es256
    )
    assert report.trust_level.level == "self_attested"
    assert (report.properties.approval_identity.state, report.properties.approval_identity.reason) == (
        "failed",
        "independent_approval_by_the_run_or_attempt_starter",
    )
    assert report.run_statement is not None
    assert [problem.reason for problem in report.run_statement.problems] == [
        "independent_approval_by_the_run_or_attempt_starter"
    ]
    assert report.run_statement.run is not None and not hasattr(report.run_statement.run, "run_started_by")


def test_the_report_copies_the_servers_reading_of_the_latest_attempt_from_its_statement() -> None:
    read = vector_report("iac", WITH_ITS_STATEMENT, verify_es256).run_statement
    assert read is not None and read.run is not None
    reading = read.run.latest_attempt_as_read
    assert reading is not None
    assert (read.run.ending_reason, reading.state, reading.read_at) == ("idle", "failed", read.run.ended_at)
    case = {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/statement_of_a_run_the_server_closed_after_its_pipeline_succeeded"},
    }
    closed = vector_report("iac", case, verify_es256).run_statement
    assert closed is not None and closed.run is not None and closed.run.latest_attempt_as_read is not None
    assert (closed.run.ending, closed.run.latest_attempt_as_read.state) == ("closed", "succeeded")


def test_no_verification_property_depends_on_the_servers_reading_of_the_latest_attempt() -> None:
    read = vector_report("iac", WITH_ITS_STATEMENT, verify_es256)
    unread_case = "iac/statement_of_a_run_that_became_production_that_the_server_did_not_read"
    unread = vector_report(
        "iac", {"every_accepted_record_required": False, "record": {"run_statement_case": unread_case}}, verify_es256
    )
    assert unread.run_statement is not None and unread.run_statement.run is not None
    assert unread.run_statement.run.latest_attempt_as_read is not None
    assert unread.run_statement.run.latest_attempt_as_read.state == "not_read"
    assert unread.properties == read.properties and unread.trust_level == read.trust_level


def _with_bundle_keys(car: CAR, key_ids: dict[str, str]) -> CAR:
    """``car`` with each stage in ``key_ids`` naming the served bundle's key as given."""
    stages = dict(car.stages)
    for stage, kept in car.stages.items():
        if stage.value in key_ids:
            bundle = kept.execution.bundle
            assert bundle is not None
            execution = kept.execution.model_copy(
                update={"bundle": bundle.model_copy(update={"key_id": key_ids[stage.value]})}
            )
            stages[stage] = kept.model_copy(update={"execution": execution})
    return car.model_copy(update={"stages": stages})


def _trusted(key_id: str, server: str, listed_in: ListedIn) -> TrustedKey:
    held = trusted_keys(read_trust_file(VECTOR_SIGNING_KEYS_FILE.read_bytes(), development=True).keys, None)
    return replace(held["dev-signing-key-vectors"], key_id=key_id, server=server, listed_in=listed_in)


def _the_vector_record() -> tuple[CAR, str]:
    given = report_source("iac", DEPLOYED)
    stage = next(iter(given.record.stages.values()))
    assert stage.execution.bundle is not None and stage.execution.bundle.trust_data_digest is not None
    return given.record, stage.execution.bundle.trust_data_digest


def test_the_bundle_signature_names_the_key_its_stages_and_the_server_iltero_s_trust_file_lists_it_for() -> None:
    signature = vector_report("iac", DEPLOYED, verify_es256).properties.bundle_signature
    assert (signature.state, signature.reason) == ("verified", "bundle_signature_checked")
    assert signature.detail == (
        "the plan, pre_deploy and post_deploy stages' bundles are signed by key dev-signing-key-vectors, "
        "which Iltero's trust file lists for the server development"
    )


def test_the_bundle_signature_names_the_operator_whose_trust_file_lists_the_key() -> None:
    car, held = _the_vector_record()
    keys = {OPERATOR_KEY_ID: _trusted(OPERATOR_KEY_ID, OPERATOR_SERVER, "operator")}
    operator = OperatorSigningKeys(operator=OPERATOR, server=OPERATOR_SERVER, keys={}, file_digest=held)
    named = _with_bundle_keys(
        car, {"post_deploy": OPERATOR_KEY_ID, "plan": OPERATOR_KEY_ID, "pre_deploy": OPERATOR_KEY_ID}
    )
    detail = _bundle_signature(named, held, keys, operator).detail
    assert detail == (
        f"the plan, pre_deploy and post_deploy stages' bundles are signed by key {OPERATOR_KEY_ID}, "
        f"which the operator trust file of {OPERATOR} lists for the server {OPERATOR_SERVER}"
    )


def test_the_bundle_signature_names_each_distinct_key_once_with_every_stage_it_signed() -> None:
    car, held = _the_vector_record()
    keys = {
        "key-a": _trusted("key-a", "server.a.test", "iltero"),
        "key-b": _trusted("key-b", "server.b.test", "iltero"),
    }
    named = _with_bundle_keys(car, {"plan": "key-a", "pre_deploy": "key-b", "post_deploy": "key-a"})
    detail = _bundle_signature(named, held, keys, None).detail
    assert detail == (
        "the plan and post_deploy stages' bundles are signed by key key-a, which Iltero's trust file lists for the "
        "server server.a.test; the pre_deploy stage's bundle is signed by key key-b, which Iltero's trust file lists "
        "for the server server.b.test"
    )


def test_the_longest_bundle_signature_detail_fits_the_result_detail_limit() -> None:
    # The longest key id KEY_ID_PATTERN accepts.
    longest_key_id = 128
    assert re.fullmatch(KEY_ID_PATTERN, "a" * longest_key_id) and not re.fullmatch(
        KEY_ID_PATTERN, "a" * (longest_key_id + 1)
    )
    stages = sorted(RUN_STAGES, key=len, reverse=True)[:MOST_STAGES_OF_AN_ACTIVITY]
    operator = OperatorSigningKeys(
        operator="o" * MAX_OPERATOR_NAME_LENGTH, server="s" * MAX_SERVER_NAME_LENGTH, keys={}, file_digest=""
    )
    clauses = [
        _clause(_trusted(letter * longest_key_id, "s" * MAX_SERVER_NAME_LENGTH, "operator"), [stage], operator)
        for stage, letter in zip(stages, "abcd", strict=True)
    ]
    assert len("; ".join(clauses)) <= RESULT_DETAIL_MAX_LENGTH


def test_a_served_bundle_naming_a_key_the_trust_set_lacks_raises_and_writes_no_result() -> None:
    car, held = _the_vector_record()
    with pytest.raises(KeyNotHeldError):
        _bundle_signature(car, held, {}, None)


def test_a_file_not_given_beside_a_file_that_changed_fails_the_integrity_and_names_no_file() -> None:
    car, change, files = local_record_of_many_evaluations(EVALUATIONS_PER_FILE + 1)
    first, second = (each.digest for each in change.evaluations.files)
    given = {
        key: value + b" " if key == second else value for key, value in files.evaluation_files.items() if key != first
    }
    source = report_source("iac", LOCAL_RUNTIME_CHECK)
    report = _report(replace(source, record=car, files=replace(files, evaluation_files=given)))
    assert report.trust_level.reason == "integrity_failed"
    assert (report.properties.integrity.state, report.properties.integrity.reason) == ("failed", "file_digests")
    # Only files not given are named; a file that changed beside them is a failure whose detail names no file.
    assert report.properties.integrity.detail is None
    assert first not in str(report.model_dump())


def test_a_file_not_given_names_its_place_and_its_digest_in_the_integrity_detail() -> None:
    report = vector_report("iac", {**LOCAL_RUNTIME_CHECK, "without_evaluation_files": True}, verify_es256)
    detail = report.properties.integrity.detail
    assert detail is not None and "change.evaluations.files.0" in detail and "sha256:" in detail


def test_a_record_without_its_evaluation_files_whose_run_statement_does_not_hold_takes_the_statements_reason() -> None:
    source = {
        "every_accepted_record_required": False,
        "record": {"vector": "iac/local_run_runtime_check.json"},
        "run_statement": {"vector": "iac/tracked_run_runtime_check.json"},
        "without_evaluation_files": True,
    }
    report = vector_report("iac", source, verify_es256)
    assert report.run_statement is not None and report.run_statement.problems
    assert report.trust_level.reason == "run_statement_does_not_hold"
    assert {(result.state, result.reason) for _, result in report.properties} == {
        ("could_not_decide", "runtime_files_not_given")
    }
    assert report.properties.integrity.detail is not None and "not given" in report.properties.integrity.detail


def test_a_refused_record_without_its_evaluation_files_takes_the_refusal_as_its_reason() -> None:
    refused = vector_report(
        "iac",
        {
            "every_accepted_record_required": False,
            "record": {"run_statement_case": "iac/statement_listing_the_record_as_refused"},
        },
        verify_es256,
    )
    assert refused.run_statement is not None
    level = _trust_level(report_source("iac", LOCAL_RUNTIME_CHECK).record, False, True, refused.run_statement, None)
    assert (level.level, level.reason) == ("self_attested", "refused_by_server")
    accepting = vector_report("iac", {**TRACKED_RUNTIME_CHECK, "without_evaluation_files": True}, verify_es256)
    assert accepting.run_statement is not None
    level = _trust_level(report_source("iac", LOCAL_RUNTIME_CHECK).record, False, True, accepting.run_statement, None)
    assert (level.level, level.reason) == ("self_attested", "runtime_files_not_given")


def test_a_refused_record_without_its_evaluation_files_names_the_refusal_and_the_file_in_the_integrity_detail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    missing: list[tuple[str, str]] = [
        ("change.evaluations.files.0", FileNotGiven(ABSENT, "sha256:" + "a" * 64, "runtime/evaluations/001.json"))
    ]
    monkeypatch.setattr(
        "iltero_schemas.verifier.report.kept_file_findings", lambda *arguments: KeptFileFindings(missing, [], None)
    )
    case = {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/statement_listing_the_record_as_refused"},
    }
    report = vector_report("iac", case, verify_es256)
    assert report.trust_level.reason == "refused_by_server"
    assert {(result.state, result.reason) for _, result in report.properties} == {
        ("could_not_decide", "runtime_files_not_given")
    }
    detail = report.properties.integrity.detail
    assert detail is not None and "refused" in detail and "change.evaluations.files.0" in detail
