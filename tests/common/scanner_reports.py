"""Calls of the ``scanner_reports`` result and ``record_results`` that first find the problems the record's kept
scanner reports show, as ``kept_file_findings`` does for a reader."""

from __future__ import annotations

from typing import TYPE_CHECKING

from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.models.common.report_results import NO_PINS_HELD, scanner_reports_result
from iltero_schemas.verifier.record_results import record_results

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.kept_files import KeptFiles
    from iltero_schemas.models.common.verification import PropertyResult


def scanner_report_problems_of(car: CAR, files: KeptFiles) -> list[tuple[str, str]]:
    """The problems ``car``'s activity finds in the scanner reports its stages kept."""
    return ACTIVITIES[car.change.activity].kept_scanner_report_problems(car, files)


def scanner_reports_result_of(car: CAR, files: KeptFiles) -> PropertyResult:
    """The ``scanner_reports`` result of ``car``, from the problems found in its kept files."""
    return scanner_reports_result(car, scanner_report_problems_of(car, files), held_pins=NO_PINS_HELD)


def record_results_of(car: CAR, files: KeptFiles, *, finished: bool) -> dict[str, PropertyResult]:
    """``record_results`` of ``car``, from the problems found in its kept files."""
    return record_results(car, files, finished=finished, scanner_report_problems=scanner_report_problems_of(car, files))
