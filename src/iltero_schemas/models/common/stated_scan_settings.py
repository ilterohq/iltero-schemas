"""What a stage of a record says it was held to for its scanners (``Activity.stated_scan_settings``), which a reader
compares with the settings a run statement signs (``statement.differences``).

A stage states the groups of scanners it requires. A stage that holds vulnerability scans also states the age limit
its databases are measured against, the databases its scans matched against, each with the scanner that matched
against it, and the scanner pin the scans ran under. A stage of a change made with an IaC tool states the scanner pin
its scanners ran under when the Iltero CLI ran one of them.
"""

from __future__ import annotations

from dataclasses import dataclass

from iltero_schemas.models.common.scanners import ScannerRequirement
from iltero_schemas.models.image.vulnerability_scans import VulnerabilityDatabase

__all__ = ["StatedDatabase", "StatedScanSettings", "StatedVulnerabilityScanSettings", "stated_databases"]


@dataclass(frozen=True)
class StatedDatabase:
    """A database a scan by ``tool`` matched against."""

    tool: str
    database: VulnerabilityDatabase


@dataclass(frozen=True)
class StatedVulnerabilityScanSettings:
    """What a stage that holds vulnerability scans says they were measured against: the age limit (None when it names
    none), each database its scans matched against once, and the scanner pin they ran under (None when it names
    none)."""

    vulnerability_database_age_limit_days: int | None
    databases: tuple[StatedDatabase, ...]
    scanner_pin_digest: str | None


@dataclass(frozen=True)
class StatedScanSettings:
    """What a stage says it was held to for its scanners: the groups it requires, for a stage that holds vulnerability
    scans what they were measured against (None for any other stage), and, for a stage whose scanners the Iltero CLI
    ran, the scanner pin they ran under (None for any other stage, and for a stage that holds vulnerability scans,
    which state it with them)."""

    scanner_requirements: tuple[ScannerRequirement, ...]
    vulnerability_scans: StatedVulnerabilityScanSettings | None
    scanner_pin_digest: str | None

    @property
    def stated_scanner_pin_digest(self) -> str | None:
        """The scanner pin the stage's scanners or vulnerability scans ran under; None when it names none."""
        scans = self.vulnerability_scans
        return scans.scanner_pin_digest if scans is not None else self.scanner_pin_digest


def stated_databases(named: list[StatedDatabase]) -> tuple[StatedDatabase, ...]:
    """Each database of ``named`` once, in the order they are first named."""
    found: list[StatedDatabase] = []
    for each in named:
        if each not in found:
            found.append(each)
    return tuple(found)
