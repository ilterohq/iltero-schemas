"""Each scanner's report reader and the form a stage keeps its report in, side by side, so the two never drift apart."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType

from iltero_schemas.models.iac.scanner_observations import ScannerObservations
from iltero_schemas.models.iac.scanner_reports.checkov import kept_checkov, read_checkov
from iltero_schemas.models.iac.scanner_reports.common import Source
from iltero_schemas.models.iac.scanner_reports.deployed_resources_reading import DeployedResourcesReading
from iltero_schemas.models.iac.scanner_reports.prowler import kept_prowler, read_prowler
from iltero_schemas.models.iac.scanner_reports.prowler_reading import prowler_reading
from iltero_schemas.models.iac.scanner_reports.trivy import kept_trivy, read_trivy

__all__ = ["SCANNER_REPORT_READERS", "ScannerReportReader", "TOOL_READINGS", "kept_report"]


@dataclass(frozen=True)
class ScannerReportReader:
    """How the contract reads one scanner's report, and the part of the report a stage keeps: only what ``read``
    reads, which reads into the same observations as the whole report. The list ``read`` is given is what the report's
    results are read against: the addresses of the plan a scanner of the plan was given, and the checks the scanner
    checks mapping names for a scanner of the resources as deployed."""

    read: Callable[[object, list[str], Source], ScannerObservations]
    keep: Callable[[object, list[str]], object]


def _keeping_the_report_of_the_plan(keep: Callable[[object], object]) -> Callable[[object, list[str]], object]:
    """``keep`` of a scanner of the plan, which keeps the same whatever checks the mapping names."""
    return lambda report, _mapped_checks: keep(report)


SCANNER_REPORT_READERS: Mapping[str, ScannerReportReader] = MappingProxyType(
    {
        "checkov": ScannerReportReader(read=read_checkov, keep=_keeping_the_report_of_the_plan(kept_checkov)),
        "prowler": ScannerReportReader(read=read_prowler, keep=kept_prowler),
        "trivy": ScannerReportReader(read=read_trivy, keep=_keeping_the_report_of_the_plan(kept_trivy)),
    }
)


# How a scanner of the resources as deployed is read for what its report covered: the time it names for its findings,
# the accounts and regions of the findings of the mapped checks, and the resources they name.
TOOL_READINGS: Mapping[str, Callable[[object, list[str]], DeployedResourcesReading]] = MappingProxyType(
    {"prowler": prowler_reading}
)


def kept_report(tool: str, report: object, known: list[str]) -> object:
    """``report``, a report of ``tool``, as a stage keeps it; ``known`` is what ``read`` reads the report against."""
    return SCANNER_REPORT_READERS[tool].keep(report, known)
