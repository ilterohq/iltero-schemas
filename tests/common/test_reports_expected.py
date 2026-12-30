"""The result a verifier gives one property of a record: each case names a record, and the run statement it is read
with when it names one, and the result every verifier must give it, so two verifiers write the same report."""

from __future__ import annotations

import json
from typing import Any

import pytest

from iltero_schemas.change_types import ACTIVITIES
from iltero_schemas.change_types.iac.change import IacChange
from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
from iltero_schemas.change_types.image.build import ImageBuild
from iltero_schemas.change_types.image.deploy import ImageDeploy
from iltero_schemas.display.complete import reported_results
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.pinned_evaluator import evaluator_binary_result
from iltero_schemas.models.common.unknown_markers import NotSuppliedByTheServer
from iltero_schemas.models.common.verification import VerificationState
from iltero_schemas.models.common.verification_results import (
    APPLY_JOB_RESULT_ORDER,
    PRE_DEPLOY_RESULT_ORDER,
    PROPERTY_RESULTS,
    first_that_holds,
)
from iltero_schemas.models.iac.apply_job_details import (
    ONE_JOB_FLOW,
    ApplyJobDetails,
    PlanFileNotSent,
    RenderedPlan,
    RenderedPlanNotSent,
    apply_job_timing,
    rendered_plan_matches,
)
from iltero_schemas.models.iac.apply_job_results import apply_job_results
from iltero_schemas.models.iac.replan_check import ReplanCheck
from iltero_schemas.models.iac.scanner_evaluator import ScannerEvaluator
from iltero_schemas.statement.reasons import RECORD_DIFFERENCES
from iltero_schemas.vectors.paths import HAND_MADE_RECORDS
from iltero_schemas.vectors.vector_reports import report_source, run_statement_case, vector_report
from iltero_schemas.vectors.vector_run_statement_cases import case_record
from iltero_schemas.verifier import FAILED_BY_DIFFERENCE, UPGRADED_BY_RUN_STATEMENT
from tests.common.scanner_reports import record_results_of
from tests.conftest import VECTORS
from tests.records import (
    valid_case_record,
)
from tests.server_runs import (
    names_the_servers_bundle,
    verify_es256,
)

# Each case with the change type of the folder it is in.
CASES: list[dict[str, Any]] = [
    {**case, "change_type": change_type}
    for change_type in ("iac", "image")
    for case in json.loads((VECTORS / "reports_expected" / change_type / "cases.json").read_text(encoding="utf-8"))
]

# The record of a case may be the packaged one, which cites the package's paths.
PACKAGED = {SKIP_INTEGRITY_CHECKS: True}


def _record(case: dict[str, Any]) -> dict[str, Any]:
    if "run_statement_case" in case["record"]:
        return case_record(run_statement_case(case["record"]["run_statement_case"])).model_dump(
            mode="json", by_alias=True
        )
    if "vector" in case["record"]:
        document: dict[str, Any] = json.loads((VECTORS / "records" / case["record"]["vector"]).read_text("utf-8"))
        return document
    return valid_case_record(case["change_type"], case["record"]["case"])


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_an_expected_result_is_one_a_verifier_gives_its_property_for_a_record_that_holds(case: dict[str, Any]) -> None:
    car = CAR.model_validate(_record(case), context=PACKAGED)
    assert (case["state"], case["reason"]) in reported_results(case["property"])
    if (case["state"], case["reason"]) == ("not_performed", "run_opened_locally"):
        assert car.run.opened_by != "server"
    if case["property"] == "scanner_reports" and case["reason"] == "no_scanner_report":
        _names_no_scanner_report(car)
    if case["reason"] == "not_supplied_by_the_server":
        assert car.run.opened_by == "server"
    _the_value_its_reason_rests_on_holds(car, case["property"], case["state"], case["reason"])


def _names_no_scanner_report(car: CAR) -> None:
    """No stage of ``car`` names a kept scanner report: an IaC stage names no report, an image build no scan that kept
    one, and an image deploy's accepted build no scan."""
    change = car.change
    assert not any(stage.scanners and stage.scanners.reports for stage in car.stages.values())
    if isinstance(change, ImageBuild):
        scans = change.vulnerability_scans
        assert scans is None or all(scan.report_evidence_ref is None for scan in scans.scans)
    if isinstance(change, ImageDeploy):
        assert change.build is None or change.build.vulnerability_scans is None


def _the_value_its_reason_rests_on_holds(car: CAR, property_name: str, state: str, reason: str | None) -> None:
    """The value in the record a result's reason rests on, so a later edit of the record leaves no stale case."""
    pre_deploy = car.stages.get(Stage.PRE_DEPLOY)
    activity = ACTIVITIES[car.change.activity]
    if reason == "pre_deploy_pending":
        assert pre_deploy is None and Stage.PRE_DEPLOY in car.expected_stages
    if reason == "pre_deploy_out_of_scope":
        assert any(item.stage == Stage.PRE_DEPLOY and item.reason != "needs_the_server" for item in car.out_of_scope)
    if reason == "not_in_activity" and property_name == "scanner_reports":
        # An image activity gives no_scanner_report, never not_in_activity.
        assert not activity.stages_that_keep_scanner_reports and car.change.activity == "iac_change"
    elif reason == "not_in_activity" and property_name == "exceptions":
        assert (
            activity.stage_that_applies_served_exceptions is None and not activity.stages_that_apply_project_exceptions
        )
    elif reason == "not_in_activity" and property_name in APPLY_JOB_RESULT_ORDER:
        # An image deploy has a pre-deploy stage: these properties are about an infrastructure change's apply job.
        assert car.change.activity != "iac_change"
    elif reason == "not_in_activity":
        assert Stage.PRE_DEPLOY not in activity.stages
    if reason in ("no_drift_check_supplied", "drift_check_supplied_by_the_pipeline"):
        assert isinstance(car.change, IacRuntimeCheck)
        assert (car.change.drift_check is None) == (reason == "no_drift_check_supplied")
    if reason == "project_exception_relied_on":
        assert any(
            isinstance(event.provenance.evaluator, ScannerEvaluator) and event.provenance.evaluator.local_exception
            for event in car.events_if_listed
        )
    if reason == "served_exceptions_not_relied_on":
        assert car.run.opened_by == "server"
        served = [stage.served_exceptions for stage in car.stages.values() if stage.served_exceptions is not None]
        assert served and not any(used.excepted_failures for used in served)
    if reason == "served_exception_relied_on":
        assert any(
            stage.served_exceptions and stage.served_exceptions.excepted_failures for stage in car.stages.values()
        )
    if reason == "not_supplied_by_the_server":
        read = {
            "approval_identity": "approvals",
            "commit_review": "commit_review",
            "apply_job_approval_order": "approvals",
        }
        assert pre_deploy is not None and isinstance(
            getattr(pre_deploy, read.get(property_name, "apply_job_details")), NotSuppliedByTheServer
        )
    if property_name in APPLY_JOB_RESULT_ORDER:
        _the_apply_job_detail_holds(car, reason)
    if reason == "approvals_listed":
        assert pre_deploy is not None and isinstance(pre_deploy.approvals, list) and pre_deploy.approvals
    if reason == "reviewed":
        assert pre_deploy is not None and getattr(pre_deploy.commit_review, "outcome", None) == "reviewed"
    if reason == "server_bundle_named":
        assert names_the_servers_bundle(car)
    if reason == "local_assertions":
        assert not names_the_servers_bundle(car)
    no_saved_plan = isinstance(car.change, IacChange) and car.change.plan.artifact_digest_source == "not_provided"
    bound_by_redacted_plan = car.run.opened_by == "local" and no_saved_plan
    if reason == "redacted_plan_only":
        assert bound_by_redacted_plan and Stage.POST_DEPLOY in car.stages
    if (state, reason) == ("claimed_by_record", "plan_digests_compared"):
        assert not bound_by_redacted_plan
    if reason in ("plan_digests_compared", "redacted_plan_only"):
        assert isinstance(car.change, IacChange) and car.change.deployment is not None
        plan, applied = car.change.plan, car.change.deployment.plan
        named = (plan.digest, plan.artifact_digest, plan.artifact_digest_source)
        assert (named == (applied.digest, applied.artifact_digest, applied.artifact_digest_source)) == (
            state == "claimed_by_record"
        )
    if reason == "no_post_deploy_stage":
        assert Stage.POST_DEPLOY not in car.stages


# What of a case names the source its report is written from.
SOURCE_KEYS = ("record", "run_statement", "signing_keys_file_issued_later", "no_signing_keys_file")


def _alone(case: dict[str, Any]) -> bool:
    """Whether the case reads its record alone, with no run statement and no other signing keys file."""
    return not (any(key in case for key in SOURCE_KEYS if key != "record") or "run_statement_case" in case["record"])


@pytest.mark.parametrize(
    "case", [c for c in CASES if c["property"] == "reference_time" and _alone(c)], ids=lambda c: c["name"]
)
def test_the_expected_reference_time_is_the_weakest_source_the_record_states(case: dict[str, Any]) -> None:
    sources = {
        stage.reference_time.source for stage in CAR.model_validate(_record(case), context=PACKAGED).stages.values()
    }
    assert case["reason"] == ("runner_clock" if "runner_clock" in sources else "server")


@pytest.mark.parametrize("case", [c for c in CASES if c["property"] == "evaluator_binary"], ids=lambda c: c["name"])
def test_the_expected_evaluator_binary_is_the_one_the_contract_gives(case: dict[str, Any]) -> None:
    events = [AssuranceEvent.model_validate(event) for event in _record(case)["events"]]
    result = evaluator_binary_result(events)
    assert (result.state, result.reason) == (case["state"], case["reason"])


def test_the_first_result_that_holds_wins_and_none_leaves_the_stages_own() -> None:
    pending: tuple[VerificationState, str] = ("not_assessed", "pre_deploy_pending")
    local: tuple[VerificationState, str] = ("not_performed", "run_opened_locally")
    assert first_that_holds({pending, local}) == local
    relied_on: tuple[VerificationState, str] = ("claimed_by_record", "project_exception_relied_on")
    assert first_that_holds({relied_on, local}) == relied_on
    out_of_scope: tuple[VerificationState, str] = ("not_assessed", "pre_deploy_out_of_scope")
    assert first_that_holds({out_of_scope, relied_on}) == relied_on
    served: tuple[VerificationState, str] = ("claimed_by_record", "served_exception_relied_on")
    do_not_hold: tuple[VerificationState, str] = ("failed", "kept_exceptions_do_not_hold")
    assert first_that_holds({served, pending}) == served
    assert first_that_holds({do_not_hold, served, pending}) == do_not_hold == PRE_DEPLOY_RESULT_ORDER[0]
    assert first_that_holds(set()) is None


def _the_apply_job_detail_holds(car: CAR, reason: str | None) -> None:
    """The value of the apply job's details, or of change.replan_check, one of the six properties' reasons rests on."""
    pre_deploy = car.stages.get(Stage.PRE_DEPLOY)
    details = pre_deploy.apply_job_details if pre_deploy is not None else None
    if not isinstance(details, ApplyJobDetails) or not isinstance(car.change, IacChange):
        return
    assert pre_deploy is not None
    plan, replan = car.change.plan, car.change.replan_check
    timing = apply_job_timing(details, pre_deploy.approvals) if isinstance(pre_deploy.approvals, list) else None
    age = timing.plan_age_seconds if timing is not None else None
    holds = {
        "plan_age_within_limit": isinstance(age, int) and age <= details.plan_age_limit.seconds,
        "plan_older_than_limit": isinstance(age, int) and age > details.plan_age_limit.seconds,
        "plan_and_apply_in_one_job": details.flow == ONE_JOB_FLOW,
        "approval_not_required": not details.approval_requirement.required,
        "approved_before_plan_stage_record_accepted": timing is not None
        and bool(timing.approvals_given_before_plan_stage_record_accepted),
        "no_approval_after_plan_stage_record_accepted": timing is not None
        and timing.approvals_given_after_plan_stage_record_accepted == 0,
        "approved_after_plan_stage_record_accepted": timing is not None
        and timing.approvals_given_before_plan_stage_record_accepted == 0
        and bool(timing.approvals_given_after_plan_stage_record_accepted),
        "plan_file_not_sent": isinstance(details.received_plan_file_digest, PlanFileNotSent),
        "received_plan_file_differs": isinstance(details.received_plan_file_digest, str)
        and details.received_plan_file_digest != plan.artifact_digest,
        "received_plan_file_matches": details.received_plan_file_digest == plan.artifact_digest,
        "rendered_plan_not_sent": isinstance(details.rendered_plan, RenderedPlanNotSent),
        "rendered_plan_differs": isinstance(details.rendered_plan, RenderedPlan)
        and not rendered_plan_matches(details.rendered_plan, plan.digest, plan.digest_version, plan.tool),
        "rendered_plan_matches": rendered_plan_matches(
            details.rendered_plan, plan.digest, plan.digest_version, plan.tool
        ),
        "plan_differs_from_pinned_plan": details.pinned_plan_digest != plan.digest,
        "checked_plan_is_run_plan": details.pinned_plan_digest == plan.digest,
        "replan_not_compared": not isinstance(replan, ReplanCheck),
        "resource_actions_differ": isinstance(replan, ReplanCheck) and replan.differences_count > 0,
        "same_resource_actions": isinstance(replan, ReplanCheck) and replan.differences_count == 0,
    }
    if reason in holds:
        assert holds[reason], reason


@pytest.mark.parametrize(
    "case", [c for c in CASES if c["property"] in APPLY_JOB_RESULT_ORDER and _alone(c)], ids=lambda case: case["name"]
)
def test_the_expected_apply_job_result_is_the_one_the_contract_gives(case: dict[str, Any]) -> None:
    result = apply_job_results(CAR.model_validate(_record(case), context=PACKAGED))[case["property"]]
    assert (result.state, result.reason) == (case["state"], case["reason"])


def _source(case: dict[str, Any]) -> dict[str, Any]:
    return {
        "every_accepted_record_required": False,
        **{
            key: case[key]
            for key in ("record", "run_statement", "signing_keys_file_issued_later", "no_signing_keys_file")
            if key in case
        },
    }


@pytest.mark.parametrize(
    "case",
    # A hand-made record keeps no file a reader could check, so its report fails its integrity and decides nothing: its
    # expected results are the record's alone.
    [c for c in CASES if "case" not in c["record"] and c["record"].get("vector") not in HAND_MADE_RECORDS],
    ids=lambda case: case["name"],
)
def test_the_report_gives_each_expected_result_of_a_record_vector_or_run_statement_case(case: dict[str, Any]) -> None:
    report = vector_report(case["change_type"], _source(case), verify_es256)
    found = getattr(report.properties, case["property"])
    assert (found.state, found.reason) == (case["state"], case["reason"])


@pytest.mark.parametrize("case", [c for c in CASES if "case" in c["record"]], ids=lambda case: case["name"])
def test_the_record_alone_gives_each_expected_result_of_a_records_valid_case(case: dict[str, Any]) -> None:
    """A ``records_valid`` case keeps only the files the checks of its rule read, so its result is the one the record
    and those files give, read with no run statement."""
    given = report_source(case["change_type"], _source(case))
    found = record_results_of(given.record, given.files, finished=False)[case["property"]]
    assert (found.state, found.reason) == (case["state"], case["reason"])


def test_a_run_statement_case_names_no_statement_of_its_own() -> None:
    for case in CASES:
        assert not ("run_statement_case" in case["record"] and "run_statement" in case), case["name"]


# The results only a run statement, or the bundle signature, gives, each of which a case shows.
STATEMENT_RESULTS = (
    {(name, *after) for (name, _before), after in UPGRADED_BY_RUN_STATEMENT.items()}
    | {(name, "failed", code) for code, names in FAILED_BY_DIFFERENCE.items() for name in names}
    | {
        (name, "failed", "served_part_differs")
        for name in PROPERTY_RESULTS
        if ("failed", "served_part_differs") in PROPERTY_RESULTS[name]
    }
    | {
        ("integrity", "failed", "refused_by_server"),
        ("exceptions", "verified", "run_statement"),
        ("stage_completeness", "verified", "run_statement"),
        ("stage_completeness", "failed", "run_abandoned"),
        ("stage_completeness", "failed", "required_results_unanswered"),
        ("stage_completeness", "failed", "documents_never_accepted"),
        ("stage_completeness", "not_assessed", "later_record_holds_the_later_stages"),
        ("check_after_deployment", "not_assessed", "later_record_holds_the_later_stages"),
        ("bundle_signature", "verified", "bundle_signature_checked"),
    }
)


# The results whose case needs a record the Iltero CLI writes of an image build with vulnerability scans, or of a deploy
# of such a build, which no record vector holds until the Iltero CLI writes a record of an image build with
# vulnerability scans;
# ``tests/common/test_statement_scan_settings.py`` covers each on a record built in the test.
WITHOUT_A_SCANNED_IMAGE_RECORD = frozenset(
    {
        ("scanner_reports", "failed", "scanner_report_written_before_token_issued"),
        ("scanner_reports", "failed", "scanner_report_written_after_run_ended"),
        ("scanner_reports", "failed", "vulnerability_database_differs"),
        ("scanner_reports", "failed", "vulnerability_database_age_limit_differs"),
        ("scanner_reports", "failed", "scanner_pin_differs"),
    }
)
# The results whose case needs a record a stage of which holds no evaluation of a required assertion, which no record
# vector of a tracked run holds; ``tests/common/test_verifier_report.py`` covers each from the comparison that finds it.
WITHOUT_A_RECORD_LEAVING_OUT_A_REQUIRED_ASSERTION = frozenset(
    {
        ("stage_completeness", "failed", "required_results_left_out_not_listed"),
    }
)


def test_every_result_a_run_statement_or_the_bundle_signature_gives_has_a_case() -> None:
    shown = {(case["property"], case["state"], case["reason"]) for case in CASES}
    assert (
        STATEMENT_RESULTS - shown == WITHOUT_A_SCANNED_IMAGE_RECORD | WITHOUT_A_RECORD_LEAVING_OUT_A_REQUIRED_ASSERTION
    )
    assert set(FAILED_BY_DIFFERENCE) <= RECORD_DIFFERENCES
