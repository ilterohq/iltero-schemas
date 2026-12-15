"""The ``scanner_reports`` results a record of a change made with an IaC tool gives
(``Activity.scanner_reports_results``), from its scanner evaluations and the files its stages kept.

The kept files do not give a scanner evaluation (``scanner_result_problems.scanner_evidence_problems``); a group of
scanners a stage requires gave only gaps for a check and subject (``verdicts.unmet_scanner_requirement``); a kept report
the pipeline ran, or only reports the Iltero CLI ran; or no stage read a scanner report.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from iltero_schemas.models.common.scanners import PIPELINE
from iltero_schemas.models.common.verdicts import stage_scanner_requirements, unmet_scanner_requirement
from iltero_schemas.models.common.verification_states import first_problem_detail
from iltero_schemas.models.iac.scanner_result_problems import scanner_evidence_problems

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.kept_files import KeptFiles
    from iltero_schemas.models.common.verification_states import VerificationState


def _unmet_requirement(car: CAR) -> str | None:
    """The detail of the first stage whose required group of scanners gave only gaps for a check, or None."""
    for stage, record in car.stages.items():
        events = [event for event in car.listed_events if event.evaluation.stage == stage]
        unmet = unmet_scanner_requirement(events, scanner_requirements=stage_scanner_requirements(record))
        if unmet is not None:
            scanners = ", ".join(sorted(unmet))
            return f"in the {stage.value} stage, the required group of {scanners} gave only gaps for a check"
    return None


def iac_scanner_reports_results(car: CAR, files: KeptFiles) -> dict[tuple[VerificationState, str], str | None]:
    """Every ``scanner_reports`` result that holds for ``car``, a record of a change made with an IaC tool, and the
    ``files`` its stages kept, with its detail (see the module docstring)."""
    holding: dict[tuple[VerificationState, str], str | None] = {}
    problems = scanner_evidence_problems(car, files)
    if problems:
        holding[("failed", "kept_files_do_not_give_the_verdicts")] = first_problem_detail(problems)
    unmet = _unmet_requirement(car)
    if unmet is not None:
        holding[("not_performed", "scanner_requirement_not_met")] = unmet
    reports = [
        report for record in car.stages.values() if record.scanners is not None for report in record.scanners.reports
    ]
    if any(report.ran_by == PIPELINE for report in reports):
        holding[("claimed_by_record", "ran_by_pipeline")] = None
    elif reports:
        holding[("claimed_by_record", "ran_by_iltero_cli")] = None
    else:
        holding[("not_assessed", "no_scanner_report")] = None
    return holding
