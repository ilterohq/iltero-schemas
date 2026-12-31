"""The plain facts about each scanner of a container image that the contract's rules turn on, one entry per scanner.

This module imports no report reader, so the models of a record can import it.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Literal

from iltero_schemas.models.image.scanner_tools import GRYPE, TRIVY

__all__ = [
    "DatabaseRole",
    "IMAGE_SCANNER_TRAITS",
    "ImageScannerTraits",
    "JAVA_DATABASE",
    "VULNERABILITY_DATABASE",
]

# Which database of a scan an entry is: Trivy matches against its vulnerability database and, for Java packages, its
# Java database; Grype against its one vulnerability database.
DatabaseRole = Literal["vulnerability_database", "java_database"]
VULNERABILITY_DATABASE: DatabaseRole = "vulnerability_database"
JAVA_DATABASE: DatabaseRole = "java_database"


@dataclass(frozen=True)
class ImageScannerTraits:
    """The facts about one scanner of a container image."""

    display_name: str
    """The scanner's name as a sentence writes it. The sentences that say how a record differs from its run statement
    hold it, so changing it changes them."""
    databases: tuple[DatabaseRole, ...]
    """The databases it matches against, in the order a scan lists them."""
    report_names_its_database: bool
    """Whether its report names its database's schema version and build time; otherwise a metadata file of the
    database states them, when the stage kept one."""
    stage_keeps_package_counts: bool
    """Whether a stage may keep a package counts document from the same run beside its report; in a tracked run it
    must."""
    downloads_databases_by_manifest: bool
    """Whether it downloads a database by the database's manifest, not by an archive's address."""
    report_shows_its_settings: bool
    """Whether its report shows the settings that can change what it matches, hides, reads or reports."""


# Keyed by the scanner's name, with one entry for each of ``IMAGE_SCANNER_TOOLS``.
IMAGE_SCANNER_TRAITS: Mapping[str, ImageScannerTraits] = MappingProxyType(
    {
        GRYPE: ImageScannerTraits(
            display_name="Grype",
            databases=(VULNERABILITY_DATABASE,),
            report_names_its_database=True,
            stage_keeps_package_counts=True,
            downloads_databases_by_manifest=False,
            report_shows_its_settings=True,
        ),
        TRIVY: ImageScannerTraits(
            display_name="Trivy",
            databases=(VULNERABILITY_DATABASE, JAVA_DATABASE),
            report_names_its_database=False,
            stage_keeps_package_counts=False,
            downloads_databases_by_manifest=True,
            report_shows_its_settings=False,
        ),
    }
)
