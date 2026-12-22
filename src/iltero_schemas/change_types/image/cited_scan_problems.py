"""Checking an image deploy's cited vulnerability scans against the files its pre-deploy stage kept.

A reader reads every file the scans of the accepted build or scan run cite (``models.image.cited_scans``,
``accepted_image_scans``) from the copy the deploy's evidence register names, as the reader of the record that made them
does (``vulnerability_scan_problems.ScanReader``): the kept report, the platform image's manifest and Grype's package
counts document, each within its limits and checked against the record's redaction policy. It then checks that each
kept report is of the scan's scanner and that a Grype database's schema version and build time are those its report
names, and works out again, for each evaluation input the pre-deploy stage kept, its part
``vulnerability_findings`` (``accepted_image_findings``): from the cited files, at the stage's reference time, against
the scanner groups and age limit the environment sets (``ImageDeploy.vulnerability_scan_settings``). The age of each
database is measured at the deploy's own reference time: the cited scans' ``reasons`` hold what the scan showed at its
own, and are never read here.

The deploy does not check again what the record of the build or scan run alone decided: the scans' platforms against its
index, the reports' own times, and what each scan showed at its reference time (``scan_read`` and ``reasons``).
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING

from iltero_schemas.change_types.image.cited_scan_checks import NOT_IN_THE_REGISTER, register_entry
from iltero_schemas.change_types.image.scan_files import (
    OTHER_SCANNER,
    Problems,
    ScanReader,
    input_problems,
    tool_scan_of,
)
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.image.cited_scans import cited_scans
from iltero_schemas.models.image.deploy import accepted_image_scans, accepted_of
from iltero_schemas.models.image.scan_outcome import ToolScan
from iltero_schemas.models.image.vulnerability_findings_input import (
    FindingsMarker,
    PlatformImageFindings,
    accepted_image_findings,
)

if TYPE_CHECKING:
    from iltero_schemas.change_types.image.deploy import ImageDeploy
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.kept_files import KeptFiles
    from iltero_schemas.models.common.record_files import EvidenceRef
    from iltero_schemas.models.common.scanners import ScannerRequirement
    from iltero_schemas.models.image.cited_scans import CitedFile, CitedScan

__all__ = ["OTHER_DEPLOY_FINDINGS_PART", "cited_scan_findings", "cited_scan_problems", "cited_tool_scans"]

OTHER_DEPLOY_FINDINGS_PART = (
    "carries a vulnerability_findings part that is not what the files the accepted build's or scan run's scans cite "
    "give at the pre-deploy stage"
)


class _CitedScanReader:
    """Reads the files of one deploy's cited scans, noting each problem it meets."""

    def __init__(self, car: CAR, files: KeptFiles, problems: Problems) -> None:
        self.car = car
        self.reader = ScanReader(car, files, problems)
        self.problems = problems

    def _entry(self, cited: CitedFile, where: str) -> EvidenceRef | None:
        ref = register_entry(self.car, cited)
        if ref is None:
            self.problems.append((where, NOT_IN_THE_REGISTER))
        return ref

    def tool_scan(self, scan: CitedScan, where: str) -> ToolScan | None:
        """The scan as ``scan_outcome`` reads it, from the cited files; None when one of them does not hold."""
        report_ref = self._entry(scan.report, f"{where}.report")
        manifest_ref = self._entry(scan.platform_manifest, f"{where}.platform_manifest")
        counts = scan.package_counts
        counts_ref = None if counts is None else self._entry(counts, f"{where}.package_counts")
        if report_ref is None or manifest_ref is None or (counts is not None and counts_ref is None):
            return None
        report = self.reader.report(report_ref, f"{where}.report")
        manifest = self.reader.manifest(manifest_ref, f"{where}.platform_manifest")
        package_counts = None if counts_ref is None else self.reader.counts(counts_ref, f"{where}.package_counts")
        if report is None or manifest is None or (counts_ref is not None and package_counts is None):
            return None
        if report.tool != scan.tool:
            self.problems.append((f"{where}.report", OTHER_SCANNER))
            return None
        self.reader.databases(scan.databases, report, where)
        # A cited scan is one a tracked build kept every file of: no file of it was refused.
        return tool_scan_of(scan.tool, report, manifest, package_counts, scan.databases, package_counts_refused=False)


def cited_tool_scans(
    car: CAR, deploy: ImageDeploy, files: KeptFiles, problems: Problems
) -> dict[str, list[ToolScan]] | None:
    """The scans ``deploy``'s accepted build or scan run cites, by platform digest, as ``scan_outcome`` reads them from
    the ``files`` the pre-deploy stage of ``car`` kept, noting each problem with a cited file in ``problems``; None when
    a cited file does not hold, or the acceptance names no scan."""
    accepted = accepted_image_scans(deploy)
    if accepted is None or accepted.vulnerability_scans is None:
        return None
    reader = _CitedScanReader(car, files, problems)
    scans: dict[str, list[ToolScan]] = {}
    unread = False
    for where, platform_digest, scan in cited_scans(accepted.vulnerability_scans):
        tool_scan = reader.tool_scan(scan, f"{accepted.cited_at}.{where}")
        unread = unread or tool_scan is None
        if tool_scan is not None:
            scans.setdefault(platform_digest, []).append(tool_scan)
    return None if unread else scans


def cited_scan_findings(
    car: CAR,
    deploy: ImageDeploy,
    files: KeptFiles,
    *,
    reference_time: str,
    age_limit_days: int | None,
    scanner_requirements: Sequence[ScannerRequirement],
) -> tuple[list[PlatformImageFindings] | FindingsMarker | None, Problems]:
    """The part ``vulnerability_findings`` the files the scans ``deploy``'s accepted build or scan run cites give at the
    pre-deploy stage of ``car``, worked out at ``reference_time`` against ``age_limit_days`` (None: no limit) and
    ``scanner_requirements`` and nothing the record states of them, and every way those files do not hold as (where,
    what) pairs. The findings are None when a cited file does not hold. The part of an acceptance that names no scan is
    what ``accepted_image_findings`` gives without one."""
    problems: Problems = []
    scans = cited_tool_scans(car, deploy, files, problems)
    accepted = accepted_image_scans(deploy)
    if scans is None and accepted is not None and accepted.vulnerability_scans is not None:
        return None, problems
    return (
        accepted_image_findings(
            deploy.image.digest,
            accepted_of(deploy),
            scans or {},
            reference_time=reference_time,
            age_limit_days=age_limit_days,
            scanner_requirements=scanner_requirements,
        ),
        problems,
    )


def cited_scan_problems(car: CAR, deploy: ImageDeploy, files: KeptFiles) -> Problems:
    """Every way the scans ``deploy``'s accepted build or scan run cites, the body of ``car``, do not follow from the
    ``files`` its pre-deploy stage kept, as (where, what) pairs (see the module docstring): the findings the files give
    (``cited_scan_findings``, against the settings the record states) compared with the part
    ``vulnerability_findings`` of each evaluation input the stage kept. An input that is not given is not listed, so an
    empty result does not show that the evaluations read these findings. Call only on a record whose structure holds
    (``check_structure``)."""
    accepted = accepted_image_scans(deploy)
    settings = deploy.vulnerability_scan_settings
    if accepted is None or accepted.vulnerability_scans is None or settings is None:
        return []
    found, problems = cited_scan_findings(
        car,
        deploy,
        files,
        reference_time=car.stages[Stage.PRE_DEPLOY].reference_time.value,
        age_limit_days=settings.vulnerability_database_age_limit_days,
        scanner_requirements=settings.scanner_requirements,
    )
    if found is None:
        return problems
    return problems + input_problems(car, files, found, Stage.PRE_DEPLOY, OTHER_DEPLOY_FINDINGS_PART)
