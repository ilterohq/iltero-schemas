"""The scan outcome rules: what one scanner's scan of one platform image shows, from the files a stage kept.

One **member** is one scanner's scan of one platform image (``ToolScan``); the members of one platform image are its
**group** (``vulnerability_findings_input``). ``scan_outcome`` applies these 23 rows to a member, in this order. Rows 1
to 4 end the member's reading. Rows 5 to 19 each add their reason when they match: the member read the image, but what
it found cannot be trusted to be complete or current ("cannot decide"). Rows 20 to 23 come after every "cannot decide"
row; the first that matches gives the member's read. Grype's **package list** is the CycloneDX file (a standard list of
a program's packages) of the same run, which a stage keeps as its package counts document (``package_counts``).

1. Either scanner: no report, or one larger than a stage may send: ``platform_image_not_scanned``; or a report was
   given that the reader refused: ``scanner_report_refused``. Both "not read".
2. Either: the report is about another image (``report_matches_platform``), or Grype's package list is of another
   image than the platform image: ``scan_names_another_image``; its findings do not count.
3. Trivy: no manifest was kept to match the report to the image: ``scanned_image_not_confirmed``; its findings do not
   count.
4. Grype: no package list: ``package_list_not_supplied`` ("not read"); a package list was given that the reader
   refused: ``package_list_refused`` ("not read"); or a package list that counts no package of a kind the report found a
   vulnerability in: ``package_list_does_not_match_report`` ("cannot decide"). Either way its findings count.
5. Trivy: the operating system is past its end of support: ``operating_system_end_of_life``.
6. Grype: an end-of-life alert: ``operating_system_end_of_life``.
7. Grype: end-of-life alerts were off, or its database holds no end-of-life data:
   ``operating_system_end_of_life_not_checked``.
8. Trivy: Trivy names a family (neither empty nor ``none``) other than the one the distribution table gives the
   ``os-release`` id the Grype member's package list names, or the table gives that id no Trivy family:
   ``operating_system_read_as_another_distribution``.
9. Trivy: a Java result, and no build time stated for the Java database: ``java_packages_not_checked``.
10. Trivy: no Java result, while the Grype member's package list counts Java packages: ``java_packages_not_checked``.
11. Either: an ignore rule, ignore file or VEX document (a statement that a product is not affected) of the project's
    own: ``findings_hidden_by_scanner_ignore_rules``.
12. Grype: a setting other than the Iltero CLI's (``grype_settings``): ``scanner_run_with_other_settings``.
13. Either: a database whose build time is not stated: ``vulnerability_database_build_time_not_stated``.
14. Either: a database whose build time is after the reference time, when the reference time was taken after the scans
    ran: ``vulnerability_database_build_time_after_reference_time``. A tracked run's plan stage takes its reference time
    when the server issues the stage's token, before the scans run, so a database built since is not a gap there (its
    age counts as zero); row 16 judges it against the report's own time.
15. Either: its report's own time is more than ``RUNNER_CLOCK_ALLOWANCE_SECONDS`` after the reference time, when the
    reference time was taken after the scans ran: ``scanner_report_time_after_reference_time``. A tracked plan stage's
    reference time was taken before the scans, so the row does not apply to it.
16. Either: a database whose build time is more than ``RUNNER_CLOCK_ALLOWANCE_SECONDS`` after the report's own time:
    ``vulnerability_database_build_time_after_report_time``. A database whose build time is not stated is not
    compared.
17. Either: no age limit set: ``vulnerability_database_age_limit_not_set``.
18. Either: the oldest database it used is older than the limit: ``vulnerability_database_older_than_limit``. Rows 13,
    14, 17 and 18 are ``database_age``'s; Trivy's Java database counts in rows 13 to 18 only when Trivy found Java
    packages and its build time is stated (without one, row 9 already gives the reason).
19. Either: one finding with no severity, or a critical or high one with no fix state, gives its finding a marker
    (``vulnerability_findings``).
20. Either: no package read (Trivy listed none and found nothing; Grype's package list counts none):
    ``no_packages_read``.
21. Trivy: its operating-system test fails: ``operating_system_packages_not_read``.
22. Grype: its operating-system test fails, and its package list does not show the image holds nothing to read:
    ``operating_system_packages_not_read``.
23. Otherwise: read.

**Trivy's operating-system test:** Trivy names an operating system whose family is neither empty nor ``none``, and its
result of that operating system's packages lists at least one package, or holds a finding (a finding shows a package
was read).

**Grype's operating-system test:** the package list names a distribution of the closed table
(``distributions.DISTRIBUTIONS``) by its ``os-release`` id, Grype names it by the table's name, the database holds the
table's provider's data, and the package list counts at least one package of the distribution's own package URL type.
The package list shows the image holds **nothing to read** when it names no operating system and counts only language
packages; that trusts the package list, so a package no cataloger of the scanner recognises is never counted.

In a tracked run the record's checks refuse a report with a suppressed finding, a report about another image, a refused
report or package list and a missing package list before these rules run, so the rows that give those reasons meet only
a local record.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from iltero_schemas.models.image.package_counts import PackageCounts
from iltero_schemas.models.image.platform_manifest import PlatformManifest
from iltero_schemas.models.image.report_matches_platform import report_matches_platform_image
from iltero_schemas.models.image.scanner_reports.variants import KeptImageReport
from iltero_schemas.models.image.scanner_rules.common import JAVA_PACKAGE_URL_TYPE, ScanCriteria
from iltero_schemas.models.image.scanner_rules.grype import (
    END_OF_LIFE_ALERTS_SECTION,
    END_OF_LIFE_ALERTS_SETTING,
    END_OF_LIFE_PROVIDER,
)
from iltero_schemas.models.image.scanner_rules.trivy import (
    TRIVY_JAVA_RESULT_TYPES,
    TRIVY_NO_FAMILY,
    found_java_packages,
)
from iltero_schemas.models.image.scanner_rules.variants import IMAGE_SCANNER_RULES
from iltero_schemas.models.image.scanner_tools import ImageScannerTool
from iltero_schemas.models.image.scanner_traits import IMAGE_SCANNER_TRAITS
from iltero_schemas.models.image.vulnerability_findings import VulnerabilityFinding, vulnerability_findings_of
from iltero_schemas.models.image.vulnerability_markers import (
    PLATFORM_IMAGE_NOT_SCANNED,
    REASON_ORDER,
    SCAN_NAMES_ANOTHER_IMAGE,
    SCANNED_IMAGE_NOT_CONFIRMED,
    SCANNER_REPORT_REFUSED,
)

__all__ = [
    "END_OF_LIFE_ALERTS_SECTION",
    "END_OF_LIFE_ALERTS_SETTING",
    "END_OF_LIFE_PROVIDER",
    "JAVA_PACKAGE_URL_TYPE",
    "ScanOutcome",
    "TRIVY_JAVA_RESULT_TYPES",
    "TRIVY_NO_FAMILY",
    "ToolScan",
    "found_java_packages",
    "scan_outcome",
]


@dataclass(frozen=True)
class ToolScan:
    """One scanner's scan of one platform image, from the files the stage kept: the kept report (None when there is
    none: see row 1), the platform image's kept manifest, read (None when none was kept), the counts of Grype's
    package list (None when none was kept; a Trivy scan has none), the build times the record states for Trivy's
    vulnerability database and Java database (None when not stated), and whether the reader refused a report, or a
    Grype package list, that was given for the scan. A Grype report names its own database's build time, so a Grype
    scan states none."""

    tool: ImageScannerTool
    report: KeptImageReport | None
    platform_manifest: PlatformManifest | None
    package_counts: PackageCounts | None
    vulnerability_database_built: str | None
    java_database_built: str | None
    report_refused: bool
    package_counts_refused: bool

    def __post_init__(self) -> None:
        if self.report_refused and self.report is not None:
            raise ValueError("a scan whose report the reader refused has no report")
        traits = IMAGE_SCANNER_TRAITS[self.tool]
        if self.package_counts_refused and (
            not traits.stage_keeps_package_counts or self.report is None or self.package_counts is not None
        ):
            raise ValueError("only a Grype scan with a report and no package list had its package list refused")
        if self.report is not None and self.report.tool != self.tool:
            raise ValueError("a scan's kept report is a report of the scan's own scanner")
        if traits.report_names_its_database and (self.vulnerability_database_built or self.java_database_built):
            raise ValueError("a Grype scan states no database build time: its report names its database's")
        if not traits.stage_keeps_package_counts and self.package_counts is not None:
            raise ValueError("only a Grype scan has a package list")


@dataclass(frozen=True)
class ScanOutcome:
    """What one member's scan of a platform image shows.

    ``scan_read``: whether it read the platform image. ``reasons``: its gaps, each once, in ``REASON_ORDER``.
    ``findings``: the findings that count towards the platform image's, empty when its report cannot count (rows 1 to
    3). ``operating_system_read``: whether it read the operating system's packages, or Grype showed the image holds
    none to read; either fills another member's ``operating_system_packages_not_read``.
    """

    scan_read: bool
    reasons: tuple[str, ...]
    findings: tuple[VulnerabilityFinding, ...]
    operating_system_read: bool


def _outcome(scan_read: bool, reasons: Sequence[str], findings: list[VulnerabilityFinding], read: bool) -> ScanOutcome:
    ordered = tuple(reason for reason in REASON_ORDER if reason in reasons)
    return ScanOutcome(scan_read, ordered, tuple(findings), read)


def scan_outcome(
    scan: ToolScan,
    platform_digest: str,
    *,
    group_counts: PackageCounts | None,
    reference_time: str,
    reference_time_after_the_scans: bool,
    age_limit_days: int | None,
) -> ScanOutcome:
    """What ``scan`` shows of the platform image of ``platform_digest``, at the timestamp ``reference_time`` and against
    ``age_limit_days`` (None when no limit is set), by the rows the module lists. ``reference_time_after_the_scans``
    says the reference time was taken after the scans ran, which row 15 needs. ``group_counts`` is the counts of the
    group's Grype member's package list when it is of this platform image (rows 8 and 10 of a Trivy member), or
    None."""
    report = scan.report
    counts = scan.package_counts
    if report is None:
        reason = SCANNER_REPORT_REFUSED if scan.report_refused else PLATFORM_IMAGE_NOT_SCANNED
        return _outcome(False, [reason], [], False)
    match = report_matches_platform_image(report, platform_digest, scan.platform_manifest)
    if match == "names_another_image" or (counts is not None and counts.subject != platform_digest):
        return _outcome(False, [SCAN_NAMES_ANOTHER_IMAGE], [], False)
    if match == "not_confirmed":
        return _outcome(False, [SCANNED_IMAGE_NOT_CONFIRMED], [], False)
    criteria = ScanCriteria(group_counts, reference_time, reference_time_after_the_scans, age_limit_days)
    reading = IMAGE_SCANNER_RULES[report.tool].outcome(scan, report, criteria)
    return _outcome(
        reading.scan_read, reading.reasons, vulnerability_findings_of(report), reading.operating_system_read
    )
