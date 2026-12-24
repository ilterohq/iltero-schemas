"""The result of each property of a record whose integrity holds, from the record and its kept files alone.

These are the results a verifier gives with no run statement, or with one that does not hold for the record: each is
the record's own claim, what the record shows did not happen, or what a check of its kept files found. ``report``
upgrades the results a run statement that holds for the record covers (``statement_results``).
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from iltero_schemas.change_types import ACTIVITIES
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.evaluation_batches import evaluation_counts
from iltero_schemas.models.common.pinned_evaluator import evaluator_binary_result
from iltero_schemas.models.common.pre_deploy_results import pre_deploy_holding
from iltero_schemas.models.common.report_results import NO_PINS_HELD, exception_results, scanner_reports_result
from iltero_schemas.models.common.unknown_markers import NotReadByTheStage, NotSuppliedByTheServer
from iltero_schemas.models.common.verification import PropertyResult
from iltero_schemas.models.common.verification_results import COMMIT_REVIEW_RESULTS, first_that_holds
from iltero_schemas.models.common.verification_states import RUN_STATEMENT, Result, VerificationState
from iltero_schemas.models.iac.apply_job_results import apply_job_results
from iltero_schemas.models.iac.report_results import plan_apply_match_result

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.kept_files import KeptFiles
    from iltero_schemas.models.common.run_settings_values import ExceptionsApprovedByTheRunStarter

__all__ = ["SERVED_EXCEPTION_RELIED_ON", "exceptions_result", "record_results", "result"]

# The exception result a run statement upgrades: the stage's copy of the exceptions the server served is the one the
# statement signs.
SERVED_EXCEPTION_RELIED_ON: tuple[VerificationState, str] = ("claimed_by_record", "served_exception_relied_on")


def result(state: VerificationState, reason: str | None, detail: str | None = None) -> PropertyResult:
    """A property result."""
    return PropertyResult(state=state, reason=reason, detail=detail)


def _marker(marker: NotSuppliedByTheServer | NotReadByTheStage) -> PropertyResult:
    """The result of a value the pre-deploy stage kept a marker for in place of the value itself."""
    if isinstance(marker, NotSuppliedByTheServer):
        return result("could_not_decide", "not_supplied_by_the_server")
    return result("not_assessed", "not_read_by_the_stage")


def _approvals(car: CAR) -> PropertyResult:
    first = first_that_holds(pre_deploy_holding(car))
    if first is not None:
        return result(*first)
    stage = car.stages[Stage.PRE_DEPLOY]
    if isinstance(stage.approvals, NotSuppliedByTheServer | NotReadByTheStage):
        return _marker(stage.approvals)
    if stage.listed_approvals:
        return result("claimed_by_record", "approvals_listed")
    return result("not_performed", "no_approval_served")


def _commit_review(car: CAR) -> PropertyResult:
    first = first_that_holds(pre_deploy_holding(car))
    if first is not None:
        return result(*first)
    review = car.stages[Stage.PRE_DEPLOY].commit_review
    if isinstance(review, NotSuppliedByTheServer | NotReadByTheStage):
        return _marker(review)
    if review is None:
        # A stage of a run the server opened that kept no review at all has no answer to give.
        return result("could_not_decide", "not_supplied_by_the_server")
    return result(*COMMIT_REVIEW_RESULTS[review.outcome])


def exceptions_result(
    car: CAR,
    files: KeptFiles,
    *,
    served_copy_signed: bool,
    approved_by_the_run_starter: ExceptionsApprovedByTheRunStarter | None,
) -> PropertyResult:
    """The exception results that hold for the record and its kept files, then the pre-deploy results, in the order of
    ``verification.PRE_DEPLOY_RESULT_ORDER``: the first that holds, with its detail. With ``served_copy_signed``, a run
    statement that holds for the record signs the copy of the exceptions the server served, so relying on one is
    verified. ``approved_by_the_run_starter`` is the setting that statement signs (``exception_results``)."""
    held: dict[tuple[VerificationState, str], str | None] = dict(
        exception_results(car, files, approved_by_the_run_starter=approved_by_the_run_starter)
    )
    if served_copy_signed and SERVED_EXCEPTION_RELIED_ON in held:
        del held[SERVED_EXCEPTION_RELIED_ON]
        held[RUN_STATEMENT] = None
    first = first_that_holds(set(held) | pre_deploy_holding(car))
    if first is None:
        raise ValueError("no exceptions result holds for this record, which the record model never allows")
    return result(*first, held.get(first))


def _reference_time(car: CAR) -> PropertyResult:
    if any(stage.reference_time.source == "runner_clock" for stage in car.stages.values()):
        return result("not_performed", "runner_clock")
    return result("claimed_by_record", "server")


def _stage_completeness_result(car: CAR, *, finished: bool) -> PropertyResult:
    """Every stage the record expects reported, the run is still in progress, or a finished record lacks one."""
    if car.all_expected_stages_reported:
        return result("claimed_by_record", "expected_stages")
    return result("failed", "stage_not_reported") if finished else result("not_assessed", "stages_pending")


def _check_after_deployment(car: CAR, files: KeptFiles, *, finished: bool) -> PropertyResult:
    drift_check_results = ACTIVITIES[car.change.activity].drift_check_results
    if drift_check_results is not None:
        # A drift check gives one result: the activity's function never returns more.
        (((state, reason), detail),) = drift_check_results(car, files).items()
        return result(state, reason, detail)
    if Stage.POST_VERIFY in car.stages:
        return result("claimed_by_record", "reported_by_pipeline")
    if Stage.POST_VERIFY not in ACTIVITIES[car.change.activity].stages:
        return result("not_assessed", "not_in_activity")
    left_out = next((item for item in car.out_of_scope if item.stage is Stage.POST_VERIFY), None)
    if left_out is not None:
        return result("not_assessed", left_out.reason)
    return result("not_performed", "stage_not_reported") if finished else result("not_assessed", "stage_pending")


def _names_the_servers_bundle(car: CAR) -> bool:
    """Whether a stage of the record ran over the bundle the server served."""
    return any(
        stage.execution.bundle is not None and stage.execution.bundle.kind == "server" for stage in car.stages.values()
    )


def _policy_results_of_the_record(car: CAR) -> PropertyResult:
    """``policy_results`` with no run statement that holds: the tool opened the run, the record holds no evaluation a
    server decides again, or it holds some, which only the pipeline says were decided as stated."""
    if car.run.opened_by != "server":
        return result("not_performed", "run_opened_locally")
    if evaluation_counts(car)[1] == 0:
        return result("not_assessed", "no_result_to_decide_again")
    return result("claimed_by_record", "decided_by_the_pipeline")


def record_results(
    car: CAR, files: KeptFiles, *, finished: bool, scanner_report_problems: list[tuple[str, str]]
) -> dict[str, PropertyResult]:
    """The result of every property but ``integrity`` and ``bundle_signature`` of ``car``, whose integrity holds, read
    with no run statement. ``finished`` says the record was built into a package, so a stage it still lacks will never
    be reported. ``scanner_report_problems`` are the problems its activity's ``kept_scanner_report_problems`` found
    (``kept_file_findings``), which the ``scanner_reports`` result rests on, so no scanner report is read again."""
    local: Result = ("not_performed", "local_assertions")
    return {
        "source_identity": result("not_assessed", "ci_job_held_by_server")
        if car.run.opened_by == "server"
        else result("not_performed", "run_opened_locally"),
        "approval_identity": _approvals(car),
        "bundle_used": result("claimed_by_record", "server_bundle_named")
        if _names_the_servers_bundle(car)
        else result(*local),
        "stage_completeness": _stage_completeness_result(car, finished=finished),
        "plan_apply_match": plan_apply_match_result(car),
        "check_after_deployment": _check_after_deployment(car, files, finished=finished),
        # No reader of one record can know of a deployment that left no record.
        "deployment_coverage": result("not_assessed", None),
        "exceptions": exceptions_result(car, files, served_copy_signed=False, approved_by_the_run_starter=None),
        "commit_review": _commit_review(car),
        "reference_time": _reference_time(car),
        "evaluator_binary": evaluator_binary_result(car.events_if_listed),
        "scanner_reports": scanner_reports_result(car, scanner_report_problems, held_pins=NO_PINS_HELD),
        "policy_results": _policy_results_of_the_record(car),
        **apply_job_results(car),
    }
