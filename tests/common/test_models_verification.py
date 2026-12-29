"""The verification report: a trust level, twenty-one properties, each with a result a verifier gives it, and no overall
verdict."""

from __future__ import annotations

import copy
import json
from typing import Any, get_args

import pytest
from pydantic import ValidationError

from iltero_schemas.canonical import digest_of
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.commit_review import CommitReviewOutcome
from iltero_schemas.models.common.unknown_markers import NotReadByTheStage, NotSuppliedByTheServer
from iltero_schemas.models.common.verification import (
    API_VERSION,
    BUNDLE_SIGNATURE_CHECKED,
    RESULT_DETAIL_MAX_LENGTH,
    Properties,
    VerificationReport,
    VerificationState,
)
from iltero_schemas.models.common.verification_results import COMMIT_REVIEW_RESULTS, PROPERTY_RESULTS
from iltero_schemas.statement.reasons import SCANNER_RESULTS_REFUSALS
from tests.conftest import VECTORS
from tests.records import valid_case_record

REPORT: dict[str, Any] = json.loads(
    (VECTORS / "reports" / "iac" / "verification_report.json").read_text(encoding="utf-8")
)

# The record of a run the server opened whose pre-deploy stage kept a commit review with a commit not reviewed.
NOT_REVIEWED_CASE = "iac_record_of_a_run_the_server_opened_keeping_its_commit_review_without_a_commit_review_check"
NOT_REVIEWED_REPORT: dict[str, Any] = json.loads(
    (VECTORS / "reports" / "iac" / "verification_report_commit_not_reviewed.json").read_text(encoding="utf-8")
)
# A report of a record its run statement holds for, and one of a record the statement lists as refused.
POLICY_ENFORCED_REPORT: dict[str, Any] = json.loads(
    (VECTORS / "reports" / "iac" / "verification_report_tracked_run_with_its_run_statement.json").read_text(
        encoding="utf-8"
    )
)
REFUSED_REPORT: dict[str, Any] = json.loads(
    (VECTORS / "reports" / "iac" / "verification_report_record_the_server_refused.json").read_text(encoding="utf-8")
)


def test_the_vector_validates_and_names_this_api_version() -> None:
    assert VerificationReport.model_validate(REPORT).api_version == API_VERSION


def test_a_report_names_the_twenty_one_properties_and_no_overall_verdict() -> None:
    assert list(Properties.model_fields) == [
        "integrity",
        "source_identity",
        "approval_identity",
        "bundle_signature",
        "bundle_used",
        "stage_completeness",
        "plan_apply_match",
        "check_after_deployment",
        "deployment_coverage",
        "exceptions",
        "commit_review",
        "reference_time",
        "evaluator_binary",
        "scanner_reports",
        "policy_results",
        "plan_age",
        "apply_job_approval_order",
        "received_plan_file",
        "rendered_plan",
        "pinned_plan",
        "replan_resource_actions",
    ]
    assert set(VerificationReport.model_fields) == {
        "api_version",
        "kind",
        "metadata",
        "record",
        "signing_keys_file",
        "trust_level",
        "trust_root",
        "run_statement",
        "stage_signing_keys_file_digests",
        "properties",
        "unit_records",
    }


def test_a_property_has_one_of_six_states() -> None:
    assert set(get_args(VerificationState)) == {
        "verified",
        "failed",
        "could_not_decide",
        "not_assessed",
        "not_performed",
        "claimed_by_record",
    }


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda d: d["properties"].pop("exceptions"), "Field required"),
        (
            lambda d: d["properties"].update(verified={"state": "verified", "reason": None, "detail": None}),
            "Extra inputs",
        ),
        (lambda d: d.update(verified=True), "Extra inputs"),
        (lambda d: d["properties"]["integrity"].update(state="passed"), "Input should be"),
        (lambda d: d["properties"]["integrity"].pop("reason"), "Field required"),
        (lambda d: d["record"].update(digest="sha256:abc"), "String should match pattern"),
        (lambda d: d["metadata"]["verifier"].update(name="server"), "Input should be 'iltero'"),
        (lambda d: d["metadata"].pop("verified_at"), "Field required"),
        (lambda d: d["metadata"].update(verified_at="2026-09-22 13:10"), "String should match pattern"),
        (
            lambda d: d["properties"]["integrity"].update(state="verified", reason="file_digests"),
            "integrity is one of the results",
        ),
        (
            lambda d: d["properties"]["integrity"].update(state="verified", reason="run_statement"),
            "verified by a run statement exactly when its trust level is policy_enforced",
        ),
        (
            lambda d: d["properties"]["source_identity"].update(state="verified", reason="run_statement"),
            "a property is verified by a run statement only for a policy_enforced record",
        ),
        (lambda d: d["properties"]["integrity"].update(state="failed"), "every other property is could_not_decide"),
    ],
    ids=[
        "a property missing",
        "an overall verdict among the properties",
        "an overall verdict on the report",
        "an unknown state",
        "no reason",
        "a record digest of the wrong shape",
        "another verifier",
        "no verification time",
        "a time not in RFC 3339",
        "integrity verified by digests",
        "integrity verified with no run statement",
        "a source verified with no run statement",
        "claims beside a failed integrity",
    ],
)
def test_a_report_that_does_not_hold_together_is_refused(change: Any, message: str) -> None:
    document = copy.deepcopy(REPORT)
    change(document)
    with pytest.raises(ValidationError, match=message):
        VerificationReport.model_validate(document)


def test_a_failed_integrity_with_nothing_else_taken_is_accepted() -> None:
    document = copy.deepcopy(REPORT)
    for name in document["properties"]:
        document["properties"][name] = {"state": "could_not_decide", "reason": "integrity_failed", "detail": None}
    document["properties"]["integrity"] = {"state": "failed", "reason": "file_digests", "detail": None}
    document["trust_level"] = {"level": "self_attested", "reason": "integrity_failed"}
    VerificationReport.model_validate(document)


def _without_the_files_a_record_cites(document: dict[str, Any]) -> None:
    for name in document["properties"]:
        document["properties"][name] = {
            "state": "could_not_decide",
            "reason": "runtime_files_not_given",
            "detail": None,
        }
    document["trust_level"] = {"level": "self_attested", "reason": "runtime_files_not_given"}


def test_a_report_of_a_record_whose_files_are_not_given_decides_nothing_and_says_so() -> None:
    document = copy.deepcopy(REPORT)
    _without_the_files_a_record_cites(document)
    VerificationReport.model_validate(document)


def test_a_report_that_decides_a_property_beside_a_file_not_given_is_refused() -> None:
    document = copy.deepcopy(REPORT)
    _without_the_files_a_record_cites(document)
    document["properties"]["exceptions"] = {
        "state": "claimed_by_record",
        "reason": "reported_by_pipeline",
        "detail": None,
    }
    with pytest.raises(
        ValidationError, match="every property is could_not_decide with the reason runtime_files_not_given"
    ):
        VerificationReport.model_validate(document)


def test_a_property_set_to_the_result_of_a_file_not_given_while_the_integrity_holds_is_refused() -> None:
    document = copy.deepcopy(REPORT)
    document["properties"]["exceptions"] = {
        "state": "could_not_decide",
        "reason": "runtime_files_not_given",
        "detail": None,
    }
    with pytest.raises(ValidationError, match="exceptions is one of the results a verifier gives that property"):
        VerificationReport.model_validate(document)


def test_the_trust_level_reason_of_a_file_not_given_is_given_only_to_a_record_whose_files_are_not_given() -> None:
    document = copy.deepcopy(REPORT)
    document["trust_level"] = {"level": "self_attested", "reason": "runtime_files_not_given"}
    with pytest.raises(ValidationError, match="has its integrity not decided for the same reason"):
        VerificationReport.model_validate(document)


@pytest.mark.parametrize(
    ("state", "reason"),
    [
        ("claimed_by_record", "reported_by_pipeline"),
        ("not_assessed", "stage_pending"),
        ("not_performed", "stage_not_reported"),
        ("not_assessed", "project_config"),
        ("not_assessed", "environment_policy"),
        ("not_assessed", "not_supported"),
        ("not_assessed", "not_in_activity"),
    ],
)
def test_the_verification_after_deployment_is_one_of_seven_results(state: str, reason: str) -> None:
    document = copy.deepcopy(REPORT)
    document["properties"]["check_after_deployment"] = {"state": state, "reason": reason, "detail": None}
    assert VerificationReport.model_validate(document).properties.check_after_deployment.reason == reason


@pytest.mark.parametrize(
    ("state", "reason", "message"),
    [
        ("verified", "reported_by_pipeline", "check_after_deployment is one of the results"),
        ("failed", "refused", "check_after_deployment is one of the results"),
        ("not_performed", "no_post_verify_stage", "check_after_deployment is one of the results"),
        ("not_assessed", None, "check_after_deployment is one of the results"),
        ("could_not_decide", "integrity_failed", "check_after_deployment is one of the results"),
    ],
    ids=[
        "verified by the pipeline's word",
        "a refusal only the server knows",
        "an unlisted reason",
        "no reason",
        "undetermined with the record's integrity established",
    ],
)
def test_a_verification_after_deployment_outside_the_seven_results_is_refused(
    state: str, reason: str | None, message: str
) -> None:
    document = copy.deepcopy(REPORT)
    document["properties"]["check_after_deployment"] = {"state": state, "reason": reason, "detail": None}
    with pytest.raises(ValidationError, match=message):
        VerificationReport.model_validate(document)


RESULTS = [
    (name, state, reason) for name, results in PROPERTY_RESULTS.items() for state, reason in sorted(results, key=str)
]


def _report_for(name: str, state: str, reason: str | None) -> dict[str, Any]:
    """A report vector a result fits in: a refused record's for a refusal, a policy_enforced record's for a result
    verified by its run statement, else one with no run statement."""
    if (
        (name, state, reason) == ("integrity", "failed", "refused_by_server")
        or (name, state) == ("policy_results", "failed")
        or (name, state, reason) in {("scanner_reports", "failed", each) for each in SCANNER_RESULTS_REFUSALS}
    ):
        return copy.deepcopy(REFUSED_REPORT)
    if state == "verified" and (state, reason) != BUNDLE_SIGNATURE_CHECKED:
        return copy.deepcopy(POLICY_ENFORCED_REPORT)
    return copy.deepcopy(REPORT)


@pytest.mark.parametrize(("name", "state", "reason"), RESULTS, ids=[f"{n} {s} {r}" for n, s, r in RESULTS])
def test_each_property_takes_each_result_a_verifier_gives_it(name: str, state: str, reason: str | None) -> None:
    document = _report_for(name, state, reason)
    document["properties"][name] = {"state": state, "reason": reason, "detail": None}
    VerificationReport.model_validate(document)


@pytest.mark.parametrize("name", list(PROPERTY_RESULTS))
def test_a_property_with_a_reason_outside_its_results_is_refused(name: str) -> None:
    document = copy.deepcopy(REPORT)
    document["properties"][name] = {"state": "not_assessed", "reason": "checked_by_hand", "detail": None}
    with pytest.raises(ValidationError, match=f"{name} is one of the results a verifier gives that property"):
        VerificationReport.model_validate(document)


def test_policy_results_fail_with_a_refusal_only_for_a_record_the_server_refused() -> None:
    document = copy.deepcopy(REPORT)
    document["properties"]["policy_results"] = {
        "state": "failed",
        "reason": "policy_results_differ_from_the_server",
        "detail": None,
    }
    with pytest.raises(ValidationError, match="failed with a refusal only when its trust level reason is refused_by"):
        VerificationReport.model_validate(document)


def test_a_run_still_in_progress_has_not_assessed_its_stages() -> None:
    document = copy.deepcopy(REPORT)
    document["properties"]["stage_completeness"] = {"state": "failed", "reason": "stages_pending", "detail": None}
    with pytest.raises(ValidationError, match="stage_completeness is one of the results"):
        VerificationReport.model_validate(document)


def test_a_finished_record_missing_a_stage_it_expects_failed_its_stage_completeness() -> None:
    document = copy.deepcopy(REPORT)
    document["properties"]["stage_completeness"] = {"state": "failed", "reason": "stage_not_reported", "detail": None}
    VerificationReport.model_validate(document)


def test_a_record_that_relied_on_a_served_exception_is_the_records_claim_rather_than_verified() -> None:
    document = copy.deepcopy(REPORT)
    document["properties"]["exceptions"] = {
        "state": "not_assessed",
        "reason": "served_exception_relied_on",
        "detail": None,
    }
    with pytest.raises(ValidationError, match="exceptions is one of the results"):
        VerificationReport.model_validate(document)


def test_the_commit_review_takes_one_result_per_outcome_named_by_that_outcome() -> None:
    assert set(COMMIT_REVIEW_RESULTS) == set(get_args(CommitReviewOutcome))
    assert all(reason == outcome for outcome, (_state, reason) in COMMIT_REVIEW_RESULTS.items())
    assert COMMIT_REVIEW_RESULTS["reviewed"] == ("claimed_by_record", "reviewed")
    assert {state for state, _reason in COMMIT_REVIEW_RESULTS.values()} == {
        "claimed_by_record",
        "failed",
        "could_not_decide",
        "not_performed",
    }


def test_the_results_a_verifier_gives_cannot_be_changed() -> None:
    with pytest.raises(TypeError):
        PROPERTY_RESULTS["integrity"] = frozenset()  # type: ignore[index]


def test_the_commit_review_report_names_its_record_and_gives_the_result_of_the_kept_outcome() -> None:
    document = valid_case_record("iac", NOT_REVIEWED_CASE)
    report = VerificationReport.model_validate(NOT_REVIEWED_REPORT)
    assert (report.record.uuid, report.record.digest) == (document["metadata"]["uuid"], digest_of(document))
    review = CAR.model_validate(document).stages[Stage.PRE_DEPLOY].commit_review
    assert review is not None and not isinstance(review, NotSuppliedByTheServer | NotReadByTheStage)
    result = report.properties.commit_review
    assert (result.state, result.reason) == COMMIT_REVIEW_RESULTS[review.outcome] == ("failed", "not_reviewed")


@pytest.mark.parametrize(
    ("name", "result"),
    [
        ("approval_identity", ("not_performed", "run_opened_locally")),
        ("approval_identity", ("could_not_decide", "not_supplied_by_the_server")),
        ("approval_identity", ("not_assessed", "not_read_by_the_stage")),
        ("commit_review", ("not_performed", "run_opened_locally")),
        ("commit_review", ("could_not_decide", "not_supplied_by_the_server")),
        ("commit_review", ("not_assessed", "not_read_by_the_stage")),
        ("exceptions", ("claimed_by_record", "project_exception_relied_on")),
        ("exceptions", ("claimed_by_record", "project_exceptions_file_not_relied_on")),
        ("reference_time", ("not_performed", "runner_clock")),
        ("reference_time", ("claimed_by_record", "server")),
        ("evaluator_binary", ("claimed_by_record", "pinned_binary_named")),
        ("evaluator_binary", ("failed", "other_binary_named")),
        ("evaluator_binary", ("not_assessed", "no_opa_evaluation")),
    ],
)
def test_a_verifier_says_what_it_could_and_could_not_assess(name: str, result: tuple[str, str]) -> None:
    assert result in PROPERTY_RESULTS[name]


@pytest.mark.parametrize(
    ("name", "result"),
    [
        ("exceptions", ("not_assessed", "not_read_by_the_stage")),
        ("approval_identity", ("not_performed", "not_supplied_by_the_server")),
        ("reference_time", ("verified", "server")),
        ("reference_time", ("claimed_by_record", "timestamp_authority")),
        ("reference_time", ("claimed_by_record", "runner_clock")),
        ("exceptions", ("could_not_decide", "not_supplied_by_the_server")),
    ],
    ids=[
        "a stage keeps no exceptions",
        "a tool-opened run is not missing values",
        "unsigned",
        "no such source",
        "a runner's clock is no trusted source",
        "no stage keeps the marker for exceptions",
    ],
)
def test_a_result_no_verifier_gives_is_not_among_a_propertys_results(name: str, result: tuple[str, str]) -> None:
    assert result not in PROPERTY_RESULTS[name]


def test_a_result_takes_a_plain_sentence_as_its_detail() -> None:
    document = copy.deepcopy(REPORT)
    document["properties"]["reference_time"] = {
        "state": "not_performed",
        "reason": "runner_clock",
        "detail": "the plan stage's time decided whether exception ex-1 was in force",
    }
    assert VerificationReport.model_validate(document).properties.reference_time.detail is not None


@pytest.mark.parametrize(
    ("detail", "message"),
    [
        ("", "at least 1 character"),
        ("x" * (RESULT_DETAIL_MAX_LENGTH + 1), f"at most {RESULT_DETAIL_MAX_LENGTH} characters"),
        ("a\nb", "control character"),
    ],
    ids=["empty", "too long", "a line break"],
)
def test_a_detail_is_a_bounded_plain_sentence(detail: str, message: str) -> None:
    document = copy.deepcopy(REPORT)
    document["properties"]["reference_time"]["detail"] = detail
    with pytest.raises(ValidationError, match=message):
        VerificationReport.model_validate(document)


def test_a_report_whose_integrity_is_not_decided_for_want_of_files_names_no_other_reason_than_the_statements() -> None:
    document = copy.deepcopy(REPORT)
    _without_the_files_a_record_cites(document)
    document["trust_level"] = {"level": "self_attested", "reason": "no_statement_given"}
    with pytest.raises(ValidationError, match="integrity could not be decided for want of a file or a key only when"):
        VerificationReport.model_validate(document)


def test_a_report_of_a_record_the_server_did_not_check_without_its_evaluation_files_is_accepted() -> None:
    name_of_file = "verification_report_record_the_server_received_and_did_not_check.json"
    document = json.loads((VECTORS / "reports" / "iac" / name_of_file).read_text(encoding="utf-8"))
    for name in document["properties"]:
        document["properties"][name] = {
            "state": "could_not_decide",
            "reason": "runtime_files_not_given",
            "detail": None,
        }
    assert document["trust_level"]["reason"] == "not_checked_by_the_server"
    VerificationReport.model_validate(document)


def test_a_report_of_a_refused_record_without_its_evaluation_files_is_accepted() -> None:
    document = json.loads(
        (VECTORS / "reports" / "iac" / "verification_report_record_the_server_refused.json").read_text(encoding="utf-8")
    )
    refusal = document["properties"]["integrity"]["detail"]
    for name in document["properties"]:
        document["properties"][name] = {
            "state": "could_not_decide",
            "reason": "runtime_files_not_given",
            "detail": None,
        }
    document["properties"]["integrity"]["detail"] = f"{refusal}. The first file not given is the one at a place."
    assert document["trust_level"]["reason"] == "refused_by_server"
    VerificationReport.model_validate(document)
