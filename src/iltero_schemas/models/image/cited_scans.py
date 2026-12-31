"""``AcceptedBuild.vulnerability_scans``: the vulnerability scans of the build the server accepted for an image deploy,
as the build's record names them, which the deploy's pre-deploy stage cites.

For each platform image of the build (``PlatformImageScans``), the server serves every scan of it that kept a report
(``CitedScan``): its scanner, its run details, the files the build kept of it, each **cited** by its digest, media type
and size (``CitedFile``), the databases it matched against, and what the build's record says it showed of the platform
image (``scan_read`` and ``reasons``, at the build's reference time). A platform image the build kept no report of
holds the build's gap reason in place of its scans: the marker ``platform_image_not_scanned``.

A cited scan must have the shape the scans of a tracked build's record that the server checked have: the Iltero CLI ran
it, the build kept the platform image's manifest and, for Grype, its package counts document, every database is named
by its registry, digest, size, schema version and build time, and it gives no reason a tracked build's record is refused
for. A build that names no such scans names none (``vulnerability_scans: null``), and then no scanner pin either.

The deploy keeps a copy of each cited file in its own evidence register and sends none again: the server holds them.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from typing import Annotated, Literal, NamedTuple

from pydantic import Field, model_validator

from iltero_schemas.models.common.base import StrictModel, sorted_unique
from iltero_schemas.models.common.fields import Count, Digest, Identifier
from iltero_schemas.models.common.scanners import ILTERO_CLI
from iltero_schemas.models.image.platform_manifest import MANIFEST_MEDIA_TYPES
from iltero_schemas.models.image.scanner_run_details import ImageScannerRunDetails
from iltero_schemas.models.image.scanner_tools import IMAGE_SCANNER_TOOLS, ImageScannerTool
from iltero_schemas.models.image.scanner_traits import IMAGE_SCANNER_TRAITS
from iltero_schemas.models.image.vulnerability_markers import (
    PLATFORM_IMAGE_NOT_SCANNED,
    REASON_ORDER,
    PlatformImageNotCheckable,
    PlatformImageReason,
)
from iltero_schemas.models.image.vulnerability_scans import (
    MAX_DATABASES_OF_A_SCAN,
    REFUSED_IN_A_TRACKED_RUN,
    VulnerabilityDatabase,
    check_databases,
    check_reasons_in_order,
    named_as_served,
)

__all__ = [
    "CitedField",
    "CitedFile",
    "CitedScan",
    "CitedScanFile",
    "PlatformImageScans",
    "SCANNED_PLATFORM_IMAGES",
    "WhereCited",
    "check_scanned_platform_images",
    "cited_files",
    "cited_scans",
]


class CitedFile(StrictModel):
    """A file another record keeps, cited by its digest, media type and size."""

    digest: Digest
    """The digest of the cited file."""
    media_type: Identifier
    """The file's media type, such as ``application/json``."""
    size_bytes: Count
    """The file's size in bytes."""


class CitedScan(StrictModel):
    """One scanner's scan of one platform image, as the build's record names it, with the files it kept cited."""

    tool: ImageScannerTool
    """The scanner that ran the scan: ``grype`` or ``trivy``."""
    run_details: ImageScannerRunDetails
    """What the scan ran with and who ran it, always the Iltero CLI; the details name the scan's own scanner."""
    report: CitedFile
    """The scanner report the build kept of the scan."""
    platform_manifest: CitedFile
    """The manifest the build kept of the platform image that was scanned, the description of its contents; its
    digest is the platform image's own."""
    package_counts: CitedFile | None
    """The package counts document the build kept of a Grype scan; null exactly when the scan is not Grype's."""
    databases: Annotated[list[VulnerabilityDatabase], Field(min_length=1, max_length=MAX_DATABASES_OF_A_SCAN)]
    """The databases the scan matched against: the scanner's vulnerability database, then, for Trivy only, its Java
    database when it named one; each named by its registry, digest, size, schema version and build time."""
    scan_read: bool
    """Whether the scan read the platform image, as the build's record says at the build's reference time."""
    reasons: Annotated[list[PlatformImageReason], Field(max_length=len(REASON_ORDER))]
    """Why the scan cannot decide or did not read the platform image, as the build's record gives them; each once, in
    a fixed order, and none a reason a tracked build's record is refused for."""

    @model_validator(mode="after")
    def _of_a_tracked_build(self) -> CitedScan:
        if self.run_details.tool != self.tool:
            raise ValueError("a cited scan's run details are of the scan's own scanner")
        if self.run_details.ran_by != ILTERO_CLI:
            raise ValueError("a cited scan is one the Iltero CLI ran in a tracked run")
        if (self.package_counts is not None) != IMAGE_SCANNER_TRAITS[self.tool].stage_keeps_package_counts:
            raise ValueError("a cited scan cites a package counts document exactly when it is a Grype scan")
        if self.platform_manifest.media_type not in MANIFEST_MEDIA_TYPES:
            raise ValueError(
                f"a cited platform image's manifest is a file of type {' or '.join(sorted(MANIFEST_MEDIA_TYPES))}"
            )
        check_databases(self.tool, self.databases)
        if not all(named_as_served(database) for database in self.databases):
            raise ValueError(
                "every database a cited scan matched against is named by its registry, digest, size, schema version "
                "and build time, none read from a metadata file"
            )
        check_reasons_in_order(self.reasons)
        if PLATFORM_IMAGE_NOT_SCANNED in self.reasons or set(self.reasons) & set(REFUSED_IN_A_TRACKED_RUN):
            raise ValueError(
                "a cited scan kept its report, and gives no reason a tracked run's record is refused for: "
                f"{', '.join(REFUSED_IN_A_TRACKED_RUN)}"
            )
        return self


class PlatformImageScans(StrictModel):
    """The scans the build kept a report of for one platform image, or the build's gap reason when it kept none."""

    platform_digest: Digest
    """The digest of the platform image whose scans are listed."""
    scans: (
        Annotated[list[CitedScan], Field(min_length=1, max_length=len(IMAGE_SCANNER_TOOLS))] | PlatformImageNotCheckable
    )
    """The scans of the platform image the build kept a report of, sorted by scanner, one for each scanner; the
    marker ``platform_image_not_scanned`` when the build kept no report of the platform image."""

    @model_validator(mode="after")
    def _consistent(self) -> PlatformImageScans:
        if isinstance(self.scans, PlatformImageNotCheckable):
            if self.scans.reason != PLATFORM_IMAGE_NOT_SCANNED:
                raise ValueError(
                    "a platform image the build kept no report of holds the marker platform_image_not_scanned"
                )
            return self
        if not sorted_unique([scan.tool for scan in self.scans]):
            raise ValueError("a platform image's cited scans are sorted by scanner, one per scanner")
        if any(scan.platform_manifest.digest != self.platform_digest for scan in self.scans):
            raise ValueError("a cited scan cites the manifest of its platform image, whose digest is the image's own")
        return self


# The field of a cited scan that cites a file.
CitedField = Literal["report", "platform_manifest", "package_counts"]


class CitedScanFile(NamedTuple):
    """One file the cited scans name: where the record names its scan, the field that cites it, and the file."""

    where: str
    field: CitedField
    file: CitedFile


class WhereCited(NamedTuple):
    """One cited scan: where it is under ``vulnerability_scans``, such as ``0.scans.1``, its platform image, and the
    scan."""

    where: str
    platform_digest: str
    scan: CitedScan


def cited_scans(platform_images: Sequence[PlatformImageScans]) -> Iterator[WhereCited]:
    """Each scan ``platform_images`` cite, in the order they name them."""
    for number, platform_image in enumerate(platform_images):
        if isinstance(platform_image.scans, list):
            for index, scan in enumerate(platform_image.scans):
                yield WhereCited(f"{number}.scans.{index}", platform_image.platform_digest, scan)


def cited_files(platform_images: Sequence[PlatformImageScans]) -> list[CitedScanFile]:
    """Each file ``platform_images`` cite, in the order they name them."""
    found: list[CitedScanFile] = []
    for where, _, scan in cited_scans(platform_images):
        found.append(CitedScanFile(where, "report", scan.report))
        found.append(CitedScanFile(where, "platform_manifest", scan.platform_manifest))
        if scan.package_counts is not None:
            found.append(CitedScanFile(where, "package_counts", scan.package_counts))
    return found


SCANNED_PLATFORM_IMAGES = (
    "vulnerability_scans names each platform image once, sorted by digest: those platform_digests lists, or the image "
    "itself for an image pushed as a single manifest"
)


def check_scanned_platform_images(
    platform_digests: Sequence[str], platform_images: Sequence[PlatformImageScans], image_digest: str | None
) -> None:
    """Raise ``ValueError`` unless ``platform_images`` name each of ``platform_digests`` once, in that order, or, for an
    image pushed as a single manifest (no platform digests), one platform image: the image itself when its digest
    ``image_digest`` is known (None when it is not yet)."""
    scanned = [entry.platform_digest for entry in platform_images]
    if platform_digests:
        names_the_wrong_images = scanned != list(platform_digests)
    else:
        names_the_wrong_images = len(scanned) != 1
    if names_the_wrong_images:
        raise ValueError(SCANNED_PLATFORM_IMAGES)
    if image_digest is not None and not platform_digests and scanned[0] != image_digest:
        raise ValueError(SCANNED_PLATFORM_IMAGES)
