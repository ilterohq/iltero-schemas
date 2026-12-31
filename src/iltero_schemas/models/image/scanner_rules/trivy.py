"""Trivy's rules: its words, how its report is matched to a platform image, and its rows of the scan outcome."""

from __future__ import annotations

from types import MappingProxyType

from iltero_schemas.models.image.distributions import DISTRIBUTIONS
from iltero_schemas.models.image.platform_manifest import PlatformManifest
from iltero_schemas.models.image.scanner_reports.trivy import OPERATING_SYSTEM_CLASS, TrivyReport
from iltero_schemas.models.image.scanner_reports.trivy_database import read_trivy_database_metadata
from iltero_schemas.models.image.scanner_rules.common import (
    JAVA_PACKAGE_URL_TYPE,
    ImageScannerRules,
    ReportMatch,
    ScanCriteria,
    ScanInputs,
    ScanReading,
    database_and_time_gaps,
)
from iltero_schemas.models.image.scanner_tools import TRIVY
from iltero_schemas.models.image.vulnerability_markers import (
    FINDINGS_HIDDEN_BY_SCANNER_IGNORE_RULES,
    JAVA_PACKAGES_NOT_CHECKED,
    NO_PACKAGES_READ,
    OPERATING_SYSTEM_END_OF_LIFE,
    OPERATING_SYSTEM_PACKAGES_NOT_READ,
    OPERATING_SYSTEM_READ_AS_ANOTHER_DISTRIBUTION,
)
from iltero_schemas.scanners.image.runs import CONTAINER_IMAGE_RUN, IMAGE_SCANNER_RUNS

__all__ = ["TRIVY_IGNORE_FILE", "TRIVY_JAVA_RESULT_TYPES", "TRIVY_NO_FAMILY", "TRIVY_RULES", "found_java_packages"]

# The types of Trivy's results of Java packages.
TRIVY_JAVA_RESULT_TYPES = frozenset({"gradle", "jar", "pom", "sbt"})
# The families Trivy gives when it names no system.
TRIVY_NO_FAMILY = frozenset({"", "none"})
# The one ignore file a Trivy scan the Iltero CLI ran reads: the empty file it writes in the working folder.
TRIVY_IGNORE_FILE = next(iter(IMAGE_SCANNER_RUNS[TRIVY][CONTAINER_IMAGE_RUN].working_folder_files))


def found_java_packages(report: TrivyReport) -> bool:
    """Whether the Trivy report ``report`` holds a result of Java packages, so its Java database counts in its age."""
    return any(result.type in TRIVY_JAVA_RESULT_TYPES for result in report.results)


def _matches_platform_image(
    report: TrivyReport, platform_digest: str, manifest: PlatformManifest | None
) -> ReportMatch:
    if manifest is None:
        return "not_confirmed"
    if manifest.digest != platform_digest or manifest.configuration_digest != report.configuration_digest:
        return "names_another_image"
    return "matches"


def _gaps(scan: ScanInputs, report: TrivyReport, criteria: ScanCriteria) -> list[str]:
    """Rows 5, 8, 9, 10 and 11 of a Trivy member."""
    system = report.operating_system
    group_counts = criteria.group_counts
    reasons = []
    if system is not None and system.end_of_support:
        reasons.append(OPERATING_SYSTEM_END_OF_LIFE)
    named = group_counts.operating_system if group_counts is not None else None
    distribution = DISTRIBUTIONS.get(named.id) if named is not None else None
    if (
        named is not None
        and distribution is not None
        and system is not None
        and system.family not in TRIVY_NO_FAMILY
        and system.family != distribution.trivy_family
    ):
        reasons.append(OPERATING_SYSTEM_READ_AS_ANOTHER_DISTRIBUTION)
    if found_java_packages(report) and scan.java_database_built is None:
        reasons.append(JAVA_PACKAGES_NOT_CHECKED)
    if (
        not found_java_packages(report)
        and group_counts is not None
        and group_counts.count_of(JAVA_PACKAGE_URL_TYPE) > 0
    ):
        reasons.append(JAVA_PACKAGES_NOT_CHECKED)
    if report.suppressed_findings:
        reasons.append(FINDINGS_HIDDEN_BY_SCANNER_IGNORE_RULES)
    return reasons


def _reads_operating_system(report: TrivyReport) -> bool:
    system = report.operating_system
    if system is None or system.family in TRIVY_NO_FAMILY:
        return False
    listed = any(
        result.result_class == OPERATING_SYSTEM_CLASS
        and result.type == system.family
        and (result.package_count or 0) > 0
        for result in report.results
    )
    return listed or any(finding.package_type == system.family for finding in report.findings)


def _outcome(scan: ScanInputs, report: TrivyReport, criteria: ScanCriteria) -> ScanReading:
    # The Java database counts only when Trivy found Java packages, and only with a stated build time: without one,
    # row 9 gives the Java packages' own reason.
    java = [scan.java_database_built] if found_java_packages(report) and scan.java_database_built is not None else []
    databases = [scan.vulnerability_database_built, *java]
    reasons = _gaps(scan, report, criteria) + database_and_time_gaps(databases, report.report_time, criteria)
    if not report.findings and not any((result.package_count or 0) > 0 for result in report.results):
        return ScanReading(False, [*reasons, NO_PACKAGES_READ], False)
    if not _reads_operating_system(report):
        return ScanReading(True, [*reasons, OPERATING_SYSTEM_PACKAGES_NOT_READ], False)
    return ScanReading(True, reasons, True)


def _package_url_type(kind: str) -> None:
    return None


def _database_was_imported(report: TrivyReport) -> None:
    return None


def _names_another_ignore_file(report: TrivyReport) -> bool:
    return any(suppressed.source != TRIVY_IGNORE_FILE for suppressed in report.suppressed_findings)


def _embedded_manifest(report: TrivyReport) -> None:
    return None


def _database_of_report(report: TrivyReport) -> None:
    return None


def _read_database_metadata(data: bytes, size_bytes: int, named_digest: str) -> tuple[str, str]:
    metadata = read_trivy_database_metadata(data, size_bytes=size_bytes, named_digest=named_digest)
    return str(metadata.schema_version), metadata.built


TRIVY_RULES = ImageScannerRules(
    severities=MappingProxyType({"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}),
    fix_states=MappingProxyType(
        {
            "fixed": "fix_available",
            "affected": "no_fix_available",
            "fix_deferred": "no_fix_available",
            "will_not_fix": "vendor_will_not_fix",
            "end_of_life": "vendor_will_not_fix",
            "not_affected": "vendor_says_not_affected",
            "under_investigation": "fix_state_unknown",
            "unknown": "fix_state_unknown",
        }
    ),
    package_url_type=_package_url_type,
    matches_platform_image=_matches_platform_image,
    outcome=_outcome,
    database_was_imported=_database_was_imported,
    names_another_ignore_file=_names_another_ignore_file,
    embedded_manifest=_embedded_manifest,
    database_of_report=_database_of_report,
    read_database_metadata=_read_database_metadata,
)
