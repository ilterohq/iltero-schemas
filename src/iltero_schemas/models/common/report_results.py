"""The results a verifier gives a record's exceptions and its ``scanner_reports`` property, from the record and its kept
files.

Every verifier that reads the same record and files gives the same results. ``exception_results`` gives the exception
results that hold, which a verifier passes with the pre-deploy results that hold to ``verification.first_that_holds``:
those the exceptions the server served give, then those the project's own exceptions files give, as the record's
activity reads them (``Activity.project_exception_results``). ``scanner_reports_result`` gives the ``scanner_reports``
property's one result: the first of ``verification.SCANNER_REPORTS_RESULT_ORDER`` that holds among the results the
record's activity gives (``Activity.scanner_reports_results``) and ``other_scanner_named``, when a scanner the Iltero
CLI ran names a release, platform or digest the scanner pin does not give (``pinned_scanner.pinned_scanner_problems``).
A detail names the first problem a check lists and how many more there are, never a value from a kept file. Call each
on a record whose integrity holds.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.models.common.pinned_scanner import pinned_scanner_problems
from iltero_schemas.models.common.served_exception_problems import kept_served_exceptions, served_exception_problems
from iltero_schemas.models.common.verification import SCANNER_REPORTS_RESULT_ORDER, PropertyResult
from iltero_schemas.models.common.verification_states import first_problem_detail

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.kept_files import KeptFiles
    from iltero_schemas.models.common.verification_states import VerificationState

# What a reader of the record and its kept files cannot confirm about an exception the server served.
SERVED_EXCEPTION_RELIED_ON = (
    "the kept copy gives each failure the record names as excepted; only the server that opened the run confirms that "
    "it served that copy, who approved each exception and whether one was revoked, and whether an exception was in "
    "force rests on the stage's reference time"
)
# The same, when the person who approved one of those exceptions started the run.
APPROVED_BY_RUN_STARTER = (
    "the kept copy says the person who approved an exception the record relies on started the run; "
    + SERVED_EXCEPTION_RELIED_ON
)


def _served_exception_results(
    car: CAR, problems: list[tuple[str, str]], files: KeptFiles
) -> dict[tuple[VerificationState, str], str | None]:
    """The results the exceptions the server served each stage give, beside ``problems``, every way the kept files do
    not give the exceptions the record names."""
    holding: dict[tuple[VerificationState, str], str | None] = {}
    for record in car.stages.values():
        used = record.served_exceptions
        if used is None:
            continue
        if not used.excepted_failures:
            holding[("claimed_by_record", "served_exceptions_not_relied_on")] = None
            continue
        # The fixed sentences say what the kept copy gives, so they stand only beside a copy that holds.
        holding[("claimed_by_record", "served_exception_relied_on")] = None if problems else SERVED_EXCEPTION_RELIED_ON
        served = kept_served_exceptions(record, files)
        relied_on = {each for failure in used.excepted_failures for each in failure.exception_ids}
        if served is not None and any(
            exception.id in relied_on and exception.approver_and_run_starter == "same_user"
            for exception in served.spec.exceptions
        ):
            holding[("claimed_by_record", "served_exception_approved_by_run_starter")] = (
                None if problems else APPROVED_BY_RUN_STARTER
            )
    return holding


def exception_results(car: CAR, files: KeptFiles) -> dict[tuple[VerificationState, str], str | None]:
    """Every exception result that holds for ``car``, with its detail: whether the exceptions files its stages kept
    give what it names, whether it relied on an exception the server served or one of the project's own, whether one
    of those served exceptions was approved by the person who started the run, and whether its activity applies no
    exception at any stage."""
    activity = ACTIVITIES[car.change.activity]
    project = activity.project_exception_results(car, files)
    problems = project.problems + served_exception_problems(car, files)
    holding: dict[tuple[VerificationState, str], str | None] = {}
    if problems:
        holding[("failed", "kept_exceptions_do_not_hold")] = first_problem_detail(problems)
    holding |= _served_exception_results(car, problems, files)
    holding |= project.holding
    # An activity whose stages apply no exception, the server's or the project's own, such as an image build.
    if (
        activity.stage_that_applies_served_exceptions is None
        and not activity.stages_whose_checks_scanner_results_decide
    ):
        holding[("not_assessed", "not_in_activity")] = None
    return holding


def scanner_reports_result(car: CAR, files: KeptFiles) -> PropertyResult:
    """The ``scanner_reports`` property's result for ``car``: the first that holds (see the module docstring); for an
    activity that gives none, ``not_in_activity`` when its stages keep no scanner report, and ``no_scanner_report``
    otherwise."""
    activity = ACTIVITIES[car.change.activity]
    holding = dict(activity.scanner_reports_results(car, files))
    named = pinned_scanner_problems(car)
    if named:
        holding[("failed", "other_scanner_named")] = first_problem_detail(named)
    if not holding:
        reason = "no_scanner_report" if activity.stages_that_keep_scanner_reports else "not_in_activity"
        holding[("not_assessed", reason)] = None
    state, reason = next(result for result in SCANNER_REPORTS_RESULT_ORDER if result in holding)
    return PropertyResult(state=state, reason=reason, detail=holding[(state, reason)])
