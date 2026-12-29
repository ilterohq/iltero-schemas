"""The verification report the verifier writes: the trust level and its reason, the trust root, what reading the run
statement found, the stages' signing keys files, and how a run statement upgrades or fails each property."""

from __future__ import annotations

import json
import re
from dataclasses import replace
from typing import Any

import pytest

from iltero_schemas.canonical import digest
from iltero_schemas.change_types.common.kept_file_problems import KeptFileFindings, kept_file_problems
from iltero_schemas.display.words import DISPLAY_WORDS, result_sentence
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.events_file import events_file_bytes
from iltero_schemas.models.common.fields import MOST_STAGES_OF_AN_ACTIVITY, RUN_STAGES
from iltero_schemas.models.common.kept_bundles import (
    ANOTHER_MANIFEST_ENTRY,
    KEY_NOT_IN_THE_TRUST_SET,
    KEY_REVOKED,
    SIGNATURE_NOT_COVERING_THE_FILES,
    revoked_key_detail,
)
from iltero_schemas.models.common.numbered_files import ABSENT, FileNotGiven
from iltero_schemas.models.common.report_trust import WITH_A_PROBLEM_REASONS
from iltero_schemas.models.common.run_statement import RunClosePredicate
from iltero_schemas.models.common.run_statement_subjects import StatementSubject
from iltero_schemas.models.common.verification import RESULT_DETAIL_MAX_LENGTH, RUN_STATEMENT, VerificationReport
from iltero_schemas.models.common.verification_results import PRE_DEPLOY_RESULT_ORDER, PROPERTY_RESULTS
from iltero_schemas.models.iac.runtime_evaluation_files import EVALUATIONS_PER_FILE
from iltero_schemas.statement import RecordComparison, RunStatementError, StatementDifference, run_statement_payload
from iltero_schemas.statement.reasons import (
    ASSERTIONS_OUTSIDE_THE_ACTIVITY_DIFFER,
    REQUIRED_RESULTS_LEFT_OUT_NOT_LISTED,
)
from iltero_schemas.trust import KEY_ID_PATTERN, KeyNotHeldError, SigningKeysFile, read_signing_keys_file
from iltero_schemas.vectors.vector_reports import (
    REPORT_VERIFIED_AT,
    REPORT_VERIFIER_VERSION,
    ReportSource,
    report_source,
    vector_report,
)
from iltero_schemas.vectors.vector_signing_keys import (
    ANOTHER_SERVER_KEYS_FILE,
    DEVELOPMENT_OPERATOR,
    DEVELOPMENT_SERVER,
    LATER_VECTOR_SIGNING_KEYS_FILE,
    VECTOR_SIGNING_KEYS_FILE,
    active_key_entry,
    signing_keys_file,
)
from iltero_schemas.verifier import VerificationReportWithProblems, verification_report
from iltero_schemas.verifier.record_results import SERVED_EXCEPTION_RELIED_ON
from iltero_schemas.verifier.report import _bundle_signature, _signed_clause, _trust_level
from iltero_schemas.verifier.statement_results import failed_by_differences
from tests.common.test_kept_bundles_vectors import CASES as KEPT_BUNDLE_CASES
from tests.iac.runtime_records import local_record_of_many_evaluations
from tests.kept_bundle_cases import case_inputs as kept_bundle_case_inputs
from tests.server_runs import verify_es256
from tests.statements import Signer, record_of, statement_parts

DEPLOYED = {"every_accepted_record_required": False, "record": {"vector": "iac/tracked_run_deployed.json"}}
WITH_ITS_STATEMENT = {**DEPLOYED, "run_statement": {"vector": "iac/tracked_run_deployed.json"}}
OPERATOR = "Test Operator"
OPERATOR_SERVER = "operator.test.example"
OPERATOR_KEY_ID = "operator-signing-key"
BUNDLE_KEY_ID = "dev-signing-key-vectors"
WITHOUT_FILES = "runtime_files_not_given"


def _verified(given: ReportSource, **changes: Any) -> VerificationReportWithProblems:
    arguments: dict[str, Any] = {
        "reader_checks_hold": True,
        "unpackaged_paths": given.unpackaged_paths,
        "statement": given.statement,
        "signing_keys_file": given.signing_keys_file,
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
    assert report.trust_root.key_id == "dev-server-signing-key"
    named = report.signing_keys_file
    assert named is not None and (named.operator, named.server, named.issued_at) == (
        DEVELOPMENT_OPERATOR,
        DEVELOPMENT_SERVER,
        "2026-09-01T00:00:00Z",
    )
    assert named.digest == digest(VECTOR_SIGNING_KEYS_FILE.read_bytes())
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
    assert given.signing_keys_file is not None
    found = kept_file_problems(given.record, files, given.signing_keys_file.keys, verify_es256)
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


def test_the_report_shows_the_signing_keys_file_each_stage_names() -> None:
    given = report_source("iac", DEPLOYED)
    report = _report(given)
    named = {stage: kept.execution.bundle for stage, kept in given.record.stages.items()}
    assert report.stage_signing_keys_file_digests == {
        stage: None if bundle is None else bundle.signing_keys_file_digest for stage, bundle in named.items()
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
    assert detail is not None and detail.endswith("(and 3 more differences)")


def test_an_exception_of_the_projects_own_comes_before_a_served_one_a_statement_covers() -> None:
    order = PRE_DEPLOY_RESULT_ORDER
    assert order.index(SERVED_EXCEPTION_RELIED_ON) < order.index(("claimed_by_record", "project_exception_relied_on"))
    assert order.index(("claimed_by_record", "project_exception_relied_on")) < order.index(RUN_STATEMENT)
    assert order.index(("claimed_by_record", "served_exception_approved_by_run_starter")) < order.index(RUN_STATEMENT)


def _keys_file_of_another_server(signer: Signer) -> SigningKeysFile:
    entry = active_key_entry(signer.public_der, key_id=OPERATOR_KEY_ID, valid_from="2026-01-01T00:00:00Z")
    document = signing_keys_file([entry], issued_at="2026-11-24T00:00:00Z", operator=OPERATOR, server=OPERATOR_SERVER)
    return read_signing_keys_file(json.dumps(document).encode("utf-8"), development=False)


def _report_of_another_servers_statement(*, lists_the_bundle_key: bool) -> VerificationReport:
    """The report of the deployed record with a run statement of ``OPERATOR_SERVER``, whose keys file lists the record's
    bundle key too or does not."""
    signer = Signer()
    subjects, predicate = statement_parts()
    predicate["run"]["server"] = OPERATOR_SERVER
    payload = run_statement_payload(
        [StatementSubject.model_validate(subject) for subject in subjects], RunClosePredicate.model_validate(predicate)
    ).payload
    given = report_source("iac", DEPLOYED)
    assert given.signing_keys_file is not None
    file = _keys_file_of_another_server(signer)
    held = replace(file, keys={**given.signing_keys_file.keys, **file.keys}) if lists_the_bundle_key else file
    return _report(given, statement=signer.envelope(payload, key_id=OPERATOR_KEY_ID), signing_keys_file=held)


def test_a_statement_of_another_server_names_that_server_and_does_not_hold_for_the_record() -> None:
    report = _report_of_another_servers_statement(lists_the_bundle_key=True)
    assert report.trust_root is not None and report.trust_root.key_id == OPERATOR_KEY_ID
    named = report.signing_keys_file
    assert named is not None and (named.operator, named.server) == (OPERATOR, OPERATOR_SERVER)
    # The stages loaded the development server's bundle, so the other server's statement does not hold for the record.
    assert report.run_statement is not None and {p.reason for p in report.run_statement.problems} == {
        "bundle_of_another_server"
    }
    signature = report.properties.bundle_signature
    assert (signature.state, signature.reason) == ("failed", "bundle_of_another_server")


def _assert_undecided_for_want_of_the_key(report: VerificationReport, why: str) -> None:
    """Every property is could_not_decide with signing_key_not_held, and integrity says ``why``."""
    results = {
        name: (found.state, found.reason) for name in PROPERTY_RESULTS if (found := getattr(report.properties, name))
    }
    assert set(results.values()) == {("could_not_decide", "signing_key_not_held")}
    detail = report.properties.integrity.detail
    assert (
        detail is not None
        and f"bundle names key {BUNDLE_KEY_ID} as its signer, and {why}, so its signature was not checked." in detail
    )


def test_a_record_read_with_only_another_servers_file_is_undecided_even_with_a_statement_that_server_signed() -> None:
    report = _report_of_another_servers_statement(lists_the_bundle_key=False)
    assert (report.trust_level.level, report.trust_level.reason) == ("self_attested", "signing_key_not_held")
    assert report.run_statement is not None and report.run_statement.problems == []
    _assert_undecided_for_want_of_the_key(report, "the file given does not list it")


def _without_the_bundle_key(file: SigningKeysFile | None) -> SigningKeysFile:
    assert file is not None
    return replace(file, keys={key_id: key for key_id, key in file.keys.items() if key_id != BUNDLE_KEY_ID})


def test_a_statement_that_does_not_hold_is_the_reason_even_when_the_bundle_key_is_not_held() -> None:
    given = report_source("iac", {**DEPLOYED, "record": {"run_statement_case": "iac/statement_of_another_unit"}})
    report = _report(given, signing_keys_file=_without_the_bundle_key(given.signing_keys_file))
    assert (report.trust_level.level, report.trust_level.reason) == ("self_attested", "run_statement_does_not_hold")
    _assert_undecided_for_want_of_the_key(report, "the file given does not list it")


STATEMENT_KEY_NOT_HELD = {**DEPLOYED, "record": {"run_statement_case": "iac/statement_signed_with_a_key_not_trusted"}}


def test_a_statement_whose_key_is_not_listed_is_its_own_reason_and_leaves_the_record_its_claims() -> None:
    report = _report(report_source("iac", STATEMENT_KEY_NOT_HELD))
    assert (report.trust_level.level, report.trust_level.reason) == ("self_attested", "run_statement_key_not_held")
    assert report.trust_root is None and report.run_statement is not None
    assert [problem.reason for problem in report.run_statement.problems] == ["key_not_trusted"]
    assert report.properties.integrity.state == "claimed_by_record"
    assert report.trust_level.reason in WITH_A_PROBLEM_REASONS


def test_a_missing_statement_key_comes_before_a_missing_bundle_key() -> None:
    report = _report(report_source("iac", STATEMENT_KEY_NOT_HELD), signing_keys_file=None)
    assert (report.trust_level.level, report.trust_level.reason) == ("self_attested", "run_statement_key_not_held")
    assert report.run_statement is not None
    assert [problem.reason for problem in report.run_statement.problems] == ["key_not_trusted"]
    _assert_undecided_for_want_of_the_key(report, "no signing keys file was given")


def test_leaving_out_a_runtime_file_never_hides_a_statement_whose_key_is_not_held() -> None:
    given = report_source("iac", {**TRACKED_RUNTIME_CHECK, "without_evaluation_files": True})
    assert given.signing_keys_file is not None and given.statement is not None
    listed = {key_id: key for key_id, key in given.signing_keys_file.keys.items() if key_id != "dev-server-signing-key"}
    report = _report(given, signing_keys_file=replace(given.signing_keys_file, keys=listed))
    assert report.trust_level.reason == "run_statement_key_not_held"
    integrity = report.properties.integrity
    assert (integrity.state, integrity.reason) == ("could_not_decide", "runtime_files_not_given")


def test_the_problem_of_a_statement_whose_key_is_not_held_names_the_key_only_when_it_is_a_key_id() -> None:
    given = report_source("iac", STATEMENT_KEY_NOT_HELD)
    assert given.statement is not None
    named = _report(given).run_statement
    odd = _report(given, statement=given.statement.replace(b"dev-key-not-listed", b"Not a key id")).run_statement
    assert named is not None and "the key it names (dev-key-not-listed)" in named.problems[0].sentence
    assert odd is not None and "does not list the key it names, or no such file" in odd.problems[0].sentence


def test_a_failed_integrity_comes_before_a_missing_statement_key() -> None:
    report = _report(report_source("iac", STATEMENT_KEY_NOT_HELD), reader_checks_hold=False)
    assert report.trust_level.reason == "integrity_failed"


@pytest.mark.parametrize(
    ("case", "problem"),
    [
        ("statement_signed_with_a_revoked_key", "key_revoked"),
        ("statement_signed_for_another_server", "key_of_another_server"),
    ],
)
def test_a_statement_signed_with_a_revoked_key_or_another_servers_key_does_not_hold(case: str, problem: str) -> None:
    report = _report(report_source("iac", {**DEPLOYED, "record": {"run_statement_case": f"iac/{case}"}}))
    assert report.run_statement is not None
    assert [found.reason for found in report.run_statement.problems] == [problem]
    assert report.trust_level.reason == "run_statement_does_not_hold"


def test_a_record_read_with_no_signing_keys_file_is_undecided_not_damaged() -> None:
    report = _report(report_source("iac", DEPLOYED), signing_keys_file=None)
    assert (report.trust_level.level, report.trust_level.reason) == ("self_attested", "signing_key_not_held")
    assert report.signing_keys_file is None
    _assert_undecided_for_want_of_the_key(report, "no signing keys file was given")


def test_a_record_read_with_a_file_that_lacks_the_bundle_key_is_undecided_not_damaged() -> None:
    given = report_source("iac", DEPLOYED)
    held = read_signing_keys_file(ANOTHER_SERVER_KEYS_FILE.read_bytes(), development=True)
    report = _report(given, signing_keys_file=held)
    assert (report.trust_level.level, report.trust_level.reason) == ("self_attested", "signing_key_not_held")
    _assert_undecided_for_want_of_the_key(report, "the file given does not list it")


def test_a_verified_statement_does_not_make_a_record_whose_bundle_key_is_not_listed_policy_enforced() -> None:
    given = report_source("iac", WITH_ITS_STATEMENT)
    report = _report(given, signing_keys_file=_without_the_bundle_key(given.signing_keys_file))
    assert report.trust_root is not None and report.run_statement is not None
    assert (report.trust_level.level, report.trust_level.reason) == ("self_attested", "signing_key_not_held")
    _assert_undecided_for_want_of_the_key(report, "the file given does not list it")


def test_a_missing_key_beside_a_missing_runtime_file_is_the_reason_and_the_detail_names_both() -> None:
    given = report_source("iac", {**TRACKED_RUNTIME_CHECK, "without_evaluation_files": True})
    report = _report(given, statement=None, signing_keys_file=None)
    assert report.trust_level.reason == "signing_key_not_held"
    detail = report.properties.integrity.detail
    assert detail is not None and BUNDLE_KEY_ID in detail and "The first file not given is the one at" in detail


def test_a_changed_file_fails_the_integrity_even_when_the_bundle_key_is_not_held() -> None:
    given = report_source("iac", TRACKED_RUNTIME_CHECK)
    changed = {key: value + b" " for key, value in given.files.evaluation_files.items()}
    files = replace(given.files, evaluation_files=changed)
    report = _report(replace(given, files=files), signing_keys_file=None)
    assert report.trust_level.reason == "integrity_failed"


def _report_of_a_kept_bundle_case(name: str) -> VerificationReportWithProblems:
    """The report of the record a kept bundle case edits, over the case's tarballs, with no signing keys file. Each
    stage's events file is written again, so the record is wrong only where the case says."""
    case = next(case for case in KEPT_BUNDLE_CASES if case["name"] == name)
    document, tarballs, _ = kept_bundle_case_inputs(case)
    edited = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    for stage in edited.stages:
        listed = document["stages"][stage.value]["events"]
        data = events_file_bytes([each for each in edited.listed_events if each.evaluation.stage is stage])
        listed["digest"] = digest(data)
        for entry in document["evidence_refs"]:
            if entry["path"] == listed["path"]:
                entry.update(digest=digest(data), size_bytes=len(data))
    given = report_source("iac", DEPLOYED)
    record = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    files = replace(given.files, served_bundles=tarballs)
    return _verified(replace(given, record=record, files=files), signing_keys_file=None)


@pytest.mark.parametrize(
    ("name", "problem"),
    [
        (
            "stage_naming_a_key_its_tarball_was_not_signed_under_with_no_key_held",
            ("evidence_refs.46", SIGNATURE_NOT_COVERING_THE_FILES),
        ),
        (
            "tarball_whose_signature_does_not_cover_its_files_with_no_key_held",
            ("evidence_refs.46", SIGNATURE_NOT_COVERING_THE_FILES),
        ),
        (
            "event_naming_another_document_digest_than_its_signed_manifest_with_no_key_held",
            ("events.1.assertion.digest", ANOTHER_MANIFEST_ENTRY),
        ),
    ],
)
def test_a_changed_bundle_fails_the_integrity_even_when_no_signing_keys_file_is_given(
    name: str, problem: tuple[str, str]
) -> None:
    found = _report_of_a_kept_bundle_case(name)
    assert problem in found.kept_file_problems
    assert found.report.trust_level.reason == "integrity_failed" and found.report.properties.integrity.state == "failed"


def test_a_replaced_signature_is_undecided_when_no_signing_keys_file_is_given() -> None:
    # Only the key can show that a signature is not the server's, so the report says the signature was not checked.
    found = _report_of_a_kept_bundle_case("tarball_whose_signature_does_not_verify_under_its_key")
    assert {what for _, what in found.kept_file_problems} == {KEY_NOT_IN_THE_TRUST_SET}
    assert found.report.trust_level.reason == "signing_key_not_held"
    _assert_undecided_for_want_of_the_key(found.report, "no signing keys file was given")


@pytest.mark.parametrize(
    ("reader_checks_hold", "ending"),
    [(True, "so its signature was not checked."), (False, "Other checks of the record failed too.")],
)
def test_a_revoked_bundle_key_fails_the_integrity_and_hides_no_other_failure(
    reader_checks_hold: bool, ending: str
) -> None:
    given = report_source("iac", DEPLOYED)
    file = given.signing_keys_file
    assert file is not None
    revoked = replace(
        file.keys[BUNDLE_KEY_ID], status="revoked", revoked_at="2026-08-01T00:00:00Z", revocation_reason="lost"
    )
    keys = replace(file, keys={**file.keys, BUNDLE_KEY_ID: revoked})
    report = _report(given, signing_keys_file=keys, reader_checks_hold=reader_checks_hold)
    assert report.trust_level.reason == "integrity_failed"
    detail = report.properties.integrity.detail
    assert detail is not None and "names a signing key that was revoked" in detail and detail.endswith(ending)


def test_the_detail_of_a_revoked_bundle_key_says_when_a_kept_file_differs_too() -> None:
    revoked, changed = ("evidence_refs.6", KEY_REVOKED), ("evidence_refs.2", "is another file")
    alone = revoked_key_detail([revoked], reader_checks_hold=True)
    assert revoked_key_detail([changed, revoked], reader_checks_hold=True) == (
        f"{alone} Other checks of the record failed too."
    )
    assert revoked_key_detail([changed], reader_checks_hold=True) is None


def test_a_statement_signed_again_does_not_restore_a_record_whose_bundle_key_was_revoked() -> None:
    given = report_source(
        "iac", {**DEPLOYED, "record": {"run_statement_case": "iac/statement_reissued_after_its_key_was_revoked"}}
    )
    file = given.signing_keys_file
    assert file is not None and _report(given).trust_level.level == "policy_enforced"
    revoked = replace(
        file.keys[BUNDLE_KEY_ID], status="revoked", revoked_at="2026-08-01T00:00:00Z", revocation_reason="lost"
    )
    report = _report(given, signing_keys_file=replace(file, keys={**file.keys, BUNDLE_KEY_ID: revoked}))
    assert report.run_statement is not None and report.run_statement.problems == []
    assert (report.trust_level.level, report.trust_level.reason) == ("self_attested", "integrity_failed")


def test_a_report_of_a_local_record_given_no_signing_keys_file_names_none() -> None:
    report = _report(report_source("iac", LOCAL_RUNTIME_CHECK), signing_keys_file=None)
    assert report.signing_keys_file is None and report.trust_root is None


def test_a_statement_given_with_no_signing_keys_file_does_not_verify() -> None:
    report = _report(report_source("iac", WITH_ITS_STATEMENT), signing_keys_file=None)
    assert report.trust_level.level == "self_attested" and report.trust_root is None
    assert report.trust_level.reason == "run_statement_key_not_held"
    assert report.run_statement is not None and report.run_statement.digest is None


def test_the_report_names_the_date_the_signing_keys_file_expires() -> None:
    given = report_source("iac", DEPLOYED)
    assert given.signing_keys_file is not None
    file = replace(given.signing_keys_file, expires_at="2027-09-01T00:00:00Z")
    named = _report(given, signing_keys_file=file).signing_keys_file
    assert named is not None and named.expires_at == "2027-09-01T00:00:00Z"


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


def _readers_file(*key_ids: str) -> SigningKeysFile:
    """The reader's signing keys file, listing the vectors' bundle key under each of ``key_ids``."""
    file = read_signing_keys_file(VECTOR_SIGNING_KEYS_FILE.read_bytes(), development=True)
    key = file.keys["dev-signing-key-vectors"]
    return replace(file, keys={key_id: replace(key, key_id=key_id) for key_id in key_ids})


def _the_vector_record() -> CAR:
    return report_source("iac", DEPLOYED).record


def test_the_bundle_signature_names_the_key_and_its_stages() -> None:
    signature = vector_report("iac", DEPLOYED, verify_es256).properties.bundle_signature
    assert (signature.state, signature.reason) == ("verified", "bundle_signature_checked")
    assert signature.detail == (
        "the plan, pre_deploy and post_deploy stages' bundles are signed by key dev-signing-key-vectors"
    )


def test_the_bundle_signature_names_each_distinct_key_once_with_every_stage_it_signed() -> None:
    named = _with_bundle_keys(_the_vector_record(), {"plan": "key-a", "pre_deploy": "key-b", "post_deploy": "key-a"})
    assert _bundle_signature(named, _readers_file("key-a", "key-b")).detail == (
        "the plan and post_deploy stages' bundles are signed by key key-a; "
        "the pre_deploy stage's bundle is signed by key key-b"
    )


def test_a_stage_that_used_an_earlier_issue_of_the_signing_keys_file_is_named_and_is_no_failure() -> None:
    car = _the_vector_record()
    later = read_signing_keys_file(LATER_VECTOR_SIGNING_KEYS_FILE.read_bytes(), development=True)
    signature = _bundle_signature(car, later)
    assert (signature.state, signature.reason) == ("verified", "bundle_signature_checked")
    earlier = digest(VECTOR_SIGNING_KEYS_FILE.read_bytes())
    assert signature.detail is not None
    for stage in ("plan", "pre_deploy", "post_deploy"):
        assert (
            f"the {stage} stage says it checked its bundle with another signing keys file, {earlier}"
            in signature.detail
        )


def test_the_longest_bundle_signature_detail_fits_the_result_detail_limit() -> None:
    # The longest key id KEY_ID_PATTERN accepts.
    longest_key_id = 128
    assert re.fullmatch(KEY_ID_PATTERN, "a" * longest_key_id) and not re.fullmatch(
        KEY_ID_PATTERN, "a" * (longest_key_id + 1)
    )
    stages = sorted(RUN_STAGES, key=len, reverse=True)[:MOST_STAGES_OF_AN_ACTIVITY]
    a_digest = digest(b"")
    clauses = [_signed_clause("a" * longest_key_id, [stage]) for stage in stages]
    clauses += [
        f"the {stage} stage says it checked its bundle with another signing keys file, {a_digest}" for stage in stages
    ]
    assert len("; ".join(clauses)) <= RESULT_DETAIL_MAX_LENGTH


def test_a_served_bundle_naming_a_key_the_readers_file_lacks_raises_and_writes_no_result() -> None:
    for file in (_readers_file(), None):
        with pytest.raises(KeyNotHeldError):
            _bundle_signature(_the_vector_record(), file)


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
    level = _trust_level(
        report_source("iac", LOCAL_RUNTIME_CHECK).record, False, WITHOUT_FILES, refused.run_statement, None
    )
    assert (level.level, level.reason) == ("self_attested", "refused_by_server")
    accepting = vector_report("iac", {**TRACKED_RUNTIME_CHECK, "without_evaluation_files": True}, verify_es256)
    assert accepting.run_statement is not None
    level = _trust_level(
        report_source("iac", LOCAL_RUNTIME_CHECK).record,
        False,
        "runtime_files_not_given",
        accepting.run_statement,
        None,
    )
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
