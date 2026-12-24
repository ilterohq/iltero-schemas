"""What the project's own exceptions files a record of a change made with an IaC tool names give of its
``exceptions`` property (``Activity.project_exception_results``).

Every way those files do not give what the record names (``exception_evidence.local_exception_problems``); an
evaluation relied on an exception from the project's own file (``project_exception_relied_on``); or a stage applied the
file and no evaluation relied on it (``project_exceptions_file_not_relied_on``).
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from iltero_schemas.models.common.project_exception_results import ProjectExceptionResults
from iltero_schemas.models.iac.exception_evidence import local_exception_problems
from iltero_schemas.models.iac.scanner_evaluator import ScannerEvaluator

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.kept_files import KeptFiles
    from iltero_schemas.models.common.verification_states import VerificationState

__all__ = ["iac_project_exception_results"]


def iac_project_exception_results(car: CAR, files: KeptFiles) -> ProjectExceptionResults:
    """What the project's own exceptions files ``car`` names, among the ``files`` its stages kept, give of its
    ``exceptions`` property (see the module docstring)."""
    holding: dict[tuple[VerificationState, str], None] = {}
    if any(
        isinstance(event.provenance.evaluator, ScannerEvaluator) and event.provenance.evaluator.local_exception
        for event in car.events_if_listed
    ):
        holding[("claimed_by_record", "project_exception_relied_on")] = None
    elif any(record.scanners is not None and record.scanners.local_exceptions for record in car.stages.values()):
        holding[("claimed_by_record", "project_exceptions_file_not_relied_on")] = None
    return ProjectExceptionResults(local_exception_problems(car, files), holding)
