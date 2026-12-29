"""The results a verifier gives a record's exceptions and its ``scanner_reports`` property, from the record and its kept
files.

Every verifier that reads the same record and files gives the same results. ``exception_results`` gives the exception
results that hold, which a verifier passes with the pre-deploy results that hold to ``verification.first_that_holds``:
those the exceptions the server served give, then those the project's own exceptions files give, as the record's
activity reads them (``Activity.project_exception_results``). ``scanner_reports_result`` gives the ``scanner_reports``
property's one result: the first of ``scanner_reports_order.SCANNER_REPORTS_RESULT_ORDER`` that holds among the
results the record's activity gives (``Activity.scanner_reports_results``), ``other_scanner_named``, when a scanner
the Iltero CLI ran names a release, platform or digest the scanner pin does not give
(``pinned_scanner.pinned_scanner_problems``), and ``ran_under_another_scanner_pin``, when a stage relies on
scanner runs made under another scanner pin than the one this package ships, which were not compared with it
(``pinned_scanner.stages_under_another_scanner_pin``), which comes before ``ran_by_iltero_cli``. A stage that
names a pin neither this release of the contract nor an earlier one shipped gives ``unknown_scanner_pin`` instead,
unless a verified run statement holds that pin.
A detail names the first problem a check lists and how many more there are, never a value from a kept file. Call each
on a record whose integrity holds.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.change_types.image.deploy import ImageDeploy
from iltero_schemas.models.common.pinned_scanner import (
    pinned_scanner_problems,
    stages_under_another_scanner_pin,
    stages_under_unknown_scanner_pin,
)
from iltero_schemas.models.common.scanner_reports_order import SCANNER_REPORTS_RESULT_ORDER
from iltero_schemas.models.common.served_exception_problems import kept_served_exceptions, served_exception_problems
from iltero_schemas.models.common.verification import PropertyResult
from iltero_schemas.models.common.verification_states import first_problem_detail

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.kept_files import KeptFiles
    from iltero_schemas.models.common.run_settings_values import ExceptionsApprovedByTheRunStarter
    from iltero_schemas.models.common.verification_states import VerificationState

__all__ = [
    "ACCEPTANCE_APPROVED_BY_RUN_STARTER",
    "ACCEPTANCE_APPROVER_NOT_LINKED_TO_RUN_STARTER",
    "APPROVED_BY_RUN_STARTER",
    "APPROVER_NOT_LINKED_TO_RUN_STARTER",
    "NO_PINS_HELD",
    "SERVED_EXCEPTION_RELIED_ON",
    "exception_results",
    "scanner_reports_result",
]

# What a reader of the record and its kept files cannot confirm about an exception the server served.
SERVED_EXCEPTION_RELIED_ON = (
    "the kept copy gives each failure the record names as excepted; only the server that opened the run confirms that "
    "it served that copy, who approved each exception and whether one was revoked, and whether an exception was in "
    "force rests on the stage's reference time"
)
# The same, when the person who approved one of those exceptions started the run.
APPROVED_BY_RUN_STARTER = (
    "the kept copy says the person who approved an exception the record relies on started the run, and gives each "
    "failure the record names as excepted; unless a run statement that holds signs this copy, only the server that "
    "opened the run confirms that it served it and who approved each exception, and only that server confirms "
    "whether an exception was revoked after it served the copy"
)
# The same, when a run statement that holds for the record signs the copy, its settings say such exceptions are
# recorded, and the copy says the server could not tell whether the person who approved one of them started the run.
APPROVER_NOT_LINKED_TO_RUN_STARTER = (
    "the run's settings say such exceptions are recorded, and the copy the run statement signs says the server could "
    "not tell whether the person who approved an exception the record relies on started the run; whether an "
    "exception was revoked after the server served it stays the server's to confirm"
)


# The result for an image accepted by its digest in place of an accepted build, whose acceptance says the person who
# approved it also started the run.
ACCEPTANCE_APPROVED_BY_RUN_STARTER = (
    "the deployed image was accepted by its digest in place of an accepted build, and the acceptance the record names "
    "says the person who approved it also started the run; unless a run statement that holds signs it, only that "
    "server can confirm that it served it and who approved it"
)
# The same, when a run statement that holds for the record signs the acceptance, its settings say such approvals are
# recorded, and the acceptance says the server could not tell whether its approver started the run.
ACCEPTANCE_APPROVER_NOT_LINKED_TO_RUN_STARTER = (
    "the deployed image was accepted by its digest in place of an accepted build, the run's settings say such "
    "approvals are recorded, and the acceptance the run statement signs says the server could not tell whether the "
    "person who approved it started the run; only that server can confirm who approved it"
)


def _acceptance_results(
    car: CAR, approved_by_the_run_starter: ExceptionsApprovedByTheRunStarter | None
) -> dict[tuple[VerificationState, str], str | None]:
    """The results an image accepted by its digest gives when the person who approved the acceptance is the run's
    starter, or, under a run statement whose settings say ``recorded``, one the server could not tell from them."""
    accepted = car.change.accepted_external_image if isinstance(car.change, ImageDeploy) else None
    holding: dict[tuple[VerificationState, str], str | None] = {}
    if accepted is None:
        return holding
    if accepted.approver_and_run_starter == "same_user":
        holding[("claimed_by_record", "accepted_external_image_approved_by_run_starter")] = (
            ACCEPTANCE_APPROVED_BY_RUN_STARTER
        )
    if accepted.approver_and_run_starter == "could_not_tell" and approved_by_the_run_starter == "recorded":
        holding[("claimed_by_record", "accepted_external_image_approver_not_linked_to_run_starter")] = (
            ACCEPTANCE_APPROVER_NOT_LINKED_TO_RUN_STARTER
        )
    return holding


def _served_exception_results(
    car: CAR,
    problems: list[tuple[str, str]],
    files: KeptFiles,
    approved_by_the_run_starter: ExceptionsApprovedByTheRunStarter | None,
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
        if (
            served is not None
            and approved_by_the_run_starter == "recorded"
            and any(
                exception.id in relied_on and exception.approver_and_run_starter == "could_not_tell"
                for exception in served.spec.exceptions
            )
        ):
            holding[("claimed_by_record", "served_exception_approver_not_linked_to_run_starter")] = (
                None if problems else APPROVER_NOT_LINKED_TO_RUN_STARTER
            )
    return holding


def exception_results(
    car: CAR, files: KeptFiles, *, approved_by_the_run_starter: ExceptionsApprovedByTheRunStarter | None
) -> dict[tuple[VerificationState, str], str | None]:
    """Every exception result that holds for ``car``, with its detail: whether the exceptions files its stages kept
    give what it names, whether it relied on an exception the server served or one of the project's own, whether one
    of those served exceptions was approved by the person who started the run, and whether its activity applies no
    exception at any stage.

    ``approved_by_the_run_starter`` is what a run statement that holds for the record says its settings do with an
    exception approved by the run's starter, or None when no such statement is given. Only ``recorded`` adds the result
    for a relied-on exception whose approver the server could not tell from the run's starter: under ``refused`` the
    server serves none, and with no statement nothing says it recorded them."""
    activity = ACTIVITIES[car.change.activity]
    project = activity.project_exception_results(car, files)
    problems = project.problems + served_exception_problems(car, files)
    holding: dict[tuple[VerificationState, str], str | None] = {}
    if problems:
        holding[("failed", "kept_exceptions_do_not_hold")] = first_problem_detail(problems)
    holding |= _served_exception_results(car, problems, files, approved_by_the_run_starter)
    holding |= _acceptance_results(car, approved_by_the_run_starter)
    holding |= project.holding
    # An activity whose stages apply no exception, the server's or the project's own, such as an image build.
    if activity.stage_that_applies_served_exceptions is None and not activity.stages_that_apply_project_exceptions:
        holding[("not_assessed", "not_in_activity")] = None
    return holding


# The scanner pins a reader holds when no run statement holds for the record.
NO_PINS_HELD: frozenset[str] = frozenset()


def scanner_reports_result(
    car: CAR, scanner_report_problems: list[tuple[str, str]], *, held_pins: frozenset[str]
) -> PropertyResult:
    """The ``scanner_reports`` property's result for ``car``: the first that holds (see the module docstring); for an
    activity that gives none, ``not_in_activity`` when its stages keep no scanner report, and ``no_scanner_report``
    otherwise. ``scanner_report_problems`` are the record's activity's ``kept_scanner_report_problems``, which
    ``kept_file_findings`` has found already, so no kept file is read here. ``held_pins`` are the scanner pins a run
    statement that holds for the record holds."""
    activity = ACTIVITIES[car.change.activity]
    holding = dict(activity.scanner_reports_results(car, scanner_report_problems))
    named = pinned_scanner_problems(car)
    if named:
        holding[("failed", "other_scanner_named")] = first_problem_detail(named)
    other_pins = stages_under_another_scanner_pin(car)
    unknown = stages_under_unknown_scanner_pin(car, held_pins)
    if unknown:
        stage, pin = unknown[0]
        more = f" (and {len(unknown) - 1} more stages name one)" if len(unknown) > 1 else ""
        holding[("failed", "unknown_scanner_pin")] = (
            f"the {stage} stage names the scanner pin {pin}, which neither this release of the contract nor an "
            f"earlier one shipped, and no verified run statement holds{more}"
        )
    if other_pins:
        stage, pin = other_pins[0]
        more = f" (and {len(other_pins) - 1} more stages under one)" if len(other_pins) > 1 else ""
        holding[("claimed_by_record", "ran_under_another_scanner_pin")] = (
            f"the {stage} stage relies on scanner runs made under the scanner pin {pin}, not the one Iltero ships, so "
            f"the scanner release and how it was run were not compared with it{more}"
        )
    if not holding:
        reason = "no_scanner_report" if activity.stages_that_keep_scanner_reports else "not_in_activity"
        holding[("not_assessed", reason)] = None
    state, reason = next(result for result in SCANNER_REPORTS_RESULT_ORDER if result in holding)
    return PropertyResult(state=state, reason=reason, detail=holding[(state, reason)])
