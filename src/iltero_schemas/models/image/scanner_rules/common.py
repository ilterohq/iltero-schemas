"""What the rules of every scanner of a container image share. "Rows" are the numbered rules ``scan_outcome`` lists,
and a "member" is one scanner's scan of one platform image."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal, Protocol

from iltero_schemas.models.common.fields import (
    NANOSECONDS_PER_SECOND,
    RUNNER_CLOCK_ALLOWANCE_SECONDS,
    nanoseconds_between,
)
from iltero_schemas.models.image.database_age import database_age_reasons
from iltero_schemas.models.image.package_counts import PackageCounts
from iltero_schemas.models.image.platform_manifest import PlatformManifest
from iltero_schemas.models.image.vulnerability_markers import (
    SCANNER_REPORT_TIME_AFTER_REFERENCE_TIME,
    VULNERABILITY_DATABASE_BUILD_TIME_AFTER_REPORT_TIME,
)

__all__ = [
    "FixState",
    "ImageScannerRules",
    "JAVA_PACKAGE_URL_TYPE",
    "ReportMatch",
    "ScanCriteria",
    "ScanInputs",
    "ScanReading",
    "Severity",
    "database_and_time_gaps",
]

Severity = Literal["critical", "high", "medium", "low"]
FixState = Literal[
    "fix_available", "no_fix_available", "vendor_will_not_fix", "vendor_says_not_affected", "fix_state_unknown"
]
# The report matches; the report or the manifest names another image; or no manifest was kept to check a Trivy report.
ReportMatch = Literal["matches", "names_another_image", "not_confirmed"]
# The package URL type a package list gives Java packages.
JAVA_PACKAGE_URL_TYPE = "maven"


class ScanInputs(Protocol):
    """What a scanner's rows read of one scan besides its report. ``scan_outcome.ToolScan`` provides it."""

    @property
    def package_counts(self) -> PackageCounts | None: ...

    @property
    def package_counts_refused(self) -> bool: ...

    @property
    def vulnerability_database_built(self) -> str | None: ...

    @property
    def java_database_built(self) -> str | None: ...


@dataclass(frozen=True)
class ScanCriteria:
    """What a scan is compared with: the Grype package counts, the reference time and the database age limit."""

    group_counts: PackageCounts | None
    reference_time: str
    reference_time_after_the_scans: bool
    age_limit_days: int | None


@dataclass(frozen=True)
class ScanReading:
    """What a scanner's rows give of a scan: whether it read the platform image, its reasons in any order and possibly
    repeated, and whether it read the operating system's packages."""

    scan_read: bool
    reasons: Sequence[str]
    operating_system_read: bool


@dataclass(frozen=True)
class ImageScannerRules:
    """The rules of one scanner of a container image. A function that takes a report takes the scanner's own kept
    report."""

    severities: Mapping[str, Severity]
    """The scanner's severity words in the contract's words."""
    fix_states: Mapping[str, FixState]
    """The scanner's status words in the contract's words."""
    package_url_type: Callable[[str], str | None]
    """The package URL type of a kind of package a finding names, or None when the kind does not say."""
    matches_platform_image: Callable[[Any, str, PlatformManifest | None], ReportMatch]
    """Whether a report is about the platform image of a digest, given that image's manifest when one was kept."""
    outcome: Callable[[ScanInputs, Any, ScanCriteria], ScanReading]
    """The scanner's own rows of the scan outcome, for a report that is about the platform image."""
    database_was_imported: Callable[[Any], bool | None]
    """Whether a report says its database was imported from an archive; None when a report does not say where its
    database came from."""
    names_another_ignore_file: Callable[[Any], bool]
    """Whether a finding of a report was suppressed by an ignore file or statement other than the empty file the Iltero
    CLI writes. False for a scanner whose suppressed findings name rules, not files, which does not mean that nothing
    was suppressed."""
    embedded_manifest: Callable[[Any], str | None]
    """The image manifest a report embeds, as base64; None when a report embeds none."""
    database_of_report: Callable[[Any], tuple[str, str] | None]
    """The schema version and build time of the database a report names; None when a report names none."""
    read_database_metadata: Callable[[bytes, int, str], tuple[str, str]] | None
    """The schema version and build time a kept metadata file of the database states, read from its bytes, size and
    digest; None for a scanner that keeps no such file. Raises ``ReportError``."""


def database_and_time_gaps(build_times: Sequence[str | None], report_time: str, criteria: ScanCriteria) -> list[str]:
    """Rows 13 to 18 of a member that used databases of ``build_times`` (None for one whose build time is not stated)
    and wrote its report at ``report_time``."""
    after = criteria.reference_time_after_the_scans
    reasons = database_age_reasons(
        build_times, criteria.reference_time, criteria.age_limit_days, reference_time_after_the_scans=after
    )
    allowance = RUNNER_CLOCK_ALLOWANCE_SECONDS * NANOSECONDS_PER_SECOND
    if after and nanoseconds_between(criteria.reference_time, report_time) > allowance:
        reasons.append(SCANNER_REPORT_TIME_AFTER_REFERENCE_TIME)
    if any(built is not None and nanoseconds_between(report_time, built) > allowance for built in build_times):
        reasons.append(VULNERABILITY_DATABASE_BUILD_TIME_AFTER_REPORT_TIME)
    return reasons
