"""Grype's rules: its words, how its report is matched to a platform image, and its rows of the scan outcome."""

from __future__ import annotations

from types import MappingProxyType

from iltero_schemas.models.image.distributions import DISTRIBUTIONS
from iltero_schemas.models.image.package_counts import (
    GRYPE_PACKAGE_URL_TYPES,
    LANGUAGE_PACKAGE_TYPES,
    PackageCounts,
    PackageCountsError,
    check_counts_cover_report,
)
from iltero_schemas.models.image.platform_manifest import PlatformManifest
from iltero_schemas.models.image.scanner_reports.grype import DISTRIBUTION_END_OF_LIFE_ALERT, GrypeReport
from iltero_schemas.models.image.scanner_rules.common import (
    ImageScannerRules,
    ReportMatch,
    ScanCriteria,
    ScanInputs,
    ScanReading,
    database_and_time_gaps,
)
from iltero_schemas.models.image.vulnerability_markers import (
    FINDINGS_HIDDEN_BY_SCANNER_IGNORE_RULES,
    NO_PACKAGES_READ,
    OPERATING_SYSTEM_END_OF_LIFE,
    OPERATING_SYSTEM_END_OF_LIFE_NOT_CHECKED,
    OPERATING_SYSTEM_PACKAGES_NOT_READ,
    PACKAGE_LIST_DOES_NOT_MATCH_REPORT,
    PACKAGE_LIST_NOT_SUPPLIED,
    PACKAGE_LIST_REFUSED,
    SCANNER_RUN_WITH_OTHER_SETTINGS,
)
from iltero_schemas.scanners.image.grype_settings import holds_an_ignore_rule_of_its_own, runs_with_the_cli_settings

__all__ = [
    "END_OF_LIFE_ALERTS_SECTION",
    "END_OF_LIFE_ALERTS_SETTING",
    "END_OF_LIFE_PROVIDER",
    "GRYPE_IMPORTED_DATABASE",
    "GRYPE_RULES",
]

# The setting that turns Grype's end-of-life alerts on, and the provider of its database's end-of-life data.
END_OF_LIFE_ALERTS_SECTION = "alerts"
END_OF_LIFE_ALERTS_SETTING = "enable-eol-distro-warnings"
END_OF_LIFE_PROVIDER = "eol"
# Where Grype says it loaded a database it imported from an archive.
GRYPE_IMPORTED_DATABASE = "manual import"


def _matches_platform_image(
    report: GrypeReport, platform_digest: str, manifest: PlatformManifest | None
) -> ReportMatch:
    return "matches" if report.manifest_digest == platform_digest else "names_another_image"


def _gaps(report: GrypeReport) -> list[str]:
    """Rows 6, 7, 11 and 12 of a Grype member."""
    reasons = []
    if any(alert.type == DISTRIBUTION_END_OF_LIFE_ALERT for alert in report.alerts):
        reasons.append(OPERATING_SYSTEM_END_OF_LIFE)
    alerts = report.configuration.get(END_OF_LIFE_ALERTS_SECTION)
    alerts_on = isinstance(alerts, dict) and alerts.get(END_OF_LIFE_ALERTS_SETTING) is True
    if not alerts_on or END_OF_LIFE_PROVIDER not in {provider.name for provider in report.database.providers}:
        reasons.append(OPERATING_SYSTEM_END_OF_LIFE_NOT_CHECKED)
    if holds_an_ignore_rule_of_its_own(report.configuration):
        reasons.append(FINDINGS_HIDDEN_BY_SCANNER_IGNORE_RULES)
    if not runs_with_the_cli_settings(report.configuration, report.unknown_configuration_keys):
        reasons.append(SCANNER_RUN_WITH_OTHER_SETTINGS)
    return reasons


def _reads_operating_system(report: GrypeReport, counts: PackageCounts) -> bool:
    named = counts.operating_system
    distribution = DISTRIBUTIONS.get(named.id) if named is not None else None
    return (
        distribution is not None
        and report.distribution.name == distribution.grype_name
        and distribution.grype_provider in {provider.name for provider in report.database.providers}
        and counts.count_of(distribution.package_url_type) > 0
    )


def _nothing_to_read(counts: PackageCounts) -> bool:
    return counts.operating_system is None and all(
        entry.package_url_type in LANGUAGE_PACKAGE_TYPES for entry in counts.counts
    )


def _counts_every_kind_matched(counts: PackageCounts, report: GrypeReport) -> bool:
    """Whether ``counts`` count a package of every kind ``report`` found a vulnerability in; their subject is already
    the report's image."""
    try:
        check_counts_cover_report(
            counts,
            manifest_digest=report.manifest_digest,
            package_types=[finding.package_type for finding in report.findings],
        )
    except PackageCountsError:
        return False
    return True


def _outcome(scan: ScanInputs, report: GrypeReport, criteria: ScanCriteria) -> ScanReading:
    counts = scan.package_counts
    if counts is None:
        reason = PACKAGE_LIST_REFUSED if scan.package_counts_refused else PACKAGE_LIST_NOT_SUPPLIED
        return ScanReading(False, [reason], False)
    if not _counts_every_kind_matched(counts, report):
        return ScanReading(False, [PACKAGE_LIST_DOES_NOT_MATCH_REPORT], False)
    reasons = _gaps(report) + database_and_time_gaps([report.database.built], report.report_time, criteria)
    if not counts.counts:
        return ScanReading(False, [*reasons, NO_PACKAGES_READ], False)
    if _reads_operating_system(report, counts) or _nothing_to_read(counts):
        return ScanReading(True, reasons, True)
    return ScanReading(True, [*reasons, OPERATING_SYSTEM_PACKAGES_NOT_READ], False)


def _database_was_imported(report: GrypeReport) -> bool:
    return report.database.loaded_from == GRYPE_IMPORTED_DATABASE


def _names_another_ignore_file(report: GrypeReport) -> bool:
    return False


def _embedded_manifest(report: GrypeReport) -> str:
    return report.manifest


def _database_of_report(report: GrypeReport) -> tuple[str, str]:
    return report.database.schema_version, report.database.built


GRYPE_RULES = ImageScannerRules(
    severities=MappingProxyType(
        {"Critical": "critical", "High": "high", "Medium": "medium", "Low": "low", "Negligible": "low"}
    ),
    fix_states=MappingProxyType(
        {
            "fixed": "fix_available",
            "not-fixed": "no_fix_available",
            "wont-fix": "vendor_will_not_fix",
            "unknown": "fix_state_unknown",
        }
    ),
    package_url_type=GRYPE_PACKAGE_URL_TYPES.get,
    matches_platform_image=_matches_platform_image,
    outcome=_outcome,
    database_was_imported=_database_was_imported,
    names_another_ignore_file=_names_another_ignore_file,
    embedded_manifest=_embedded_manifest,
    database_of_report=_database_of_report,
    read_database_metadata=None,
)
