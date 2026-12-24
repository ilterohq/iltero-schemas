"""Whether a kept scanner report is about the platform image it was given for, and the platform images of an image.

An image built for several platforms is an index listing one platform image per platform; an image pushed as a single
manifest is its own one platform image. A scan reads one platform image, and its report matches it by digest only:

- **Grype** embeds the manifest it read; the kept report holds it and its digest, checked when the report was read. The
  report matches when that digest is the platform image's.
- **Trivy** names only the digest of the image's configuration. The report matches when the platform image's kept
  manifest hashes to the platform image's digest and names that configuration. Without the manifest, nothing shows
  which image the report is about.

The platform a report or an index names (``linux/arm64``) is the record's claim and never decides the match.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from iltero_schemas.models.image.naming import (
    check_platform_name,
    image_index_document,
    image_index_entries,
    platform_digests_in_index,
)
from iltero_schemas.models.image.platform_manifest import PlatformManifest
from iltero_schemas.models.image.scanner_reports.grype import GrypeReport
from iltero_schemas.models.image.scanner_reports.trivy import TrivyReport

__all__ = [
    "PlatformImage",
    "ReportMatch",
    "platform_images_in_index",
    "platform_images_of",
    "report_matches_platform_image",
]

# The report matches; the report or the manifest names another image; or no manifest was kept to check a Trivy report.
ReportMatch = Literal["matches", "names_another_image", "not_confirmed"]
# The parts of an index entry's platform, in the order they are written: ``linux/arm64/v8``.
_PLATFORM_PARTS = ("os", "architecture", "variant")
_PLATFORM_SEPARATOR = "/"


def report_matches_platform_image(
    report: TrivyReport | GrypeReport, platform_digest: str, manifest: PlatformManifest | None
) -> ReportMatch:
    """Whether ``report`` is about the platform image of ``platform_digest``, whose kept manifest, read, is
    ``manifest`` (None when none was kept). A Grype report needs no manifest: it holds the one it read."""
    if isinstance(report, GrypeReport):
        return "matches" if report.manifest_digest == platform_digest else "names_another_image"
    if manifest is None:
        return "not_confirmed"
    if manifest.digest != platform_digest or manifest.configuration_digest != report.configuration_digest:
        return "names_another_image"
    return "matches"


@dataclass(frozen=True)
class PlatformImage:
    """One platform image of an image: its digest, and the platform its index names, as ``os/architecture`` with the
    variant after a third ``/`` when the index names one; None for an image pushed as a single manifest, or for an
    index entry that names no platform."""

    digest: str
    platform: str | None


def _platform(entry: object) -> str | None:
    platform = entry.get("platform") if isinstance(entry, dict) else None
    if not isinstance(platform, dict):
        return None
    parts = [platform.get(name) for name in _PLATFORM_PARTS]
    if not all(isinstance(part, str) and part for part in parts[:2]):
        raise ValueError("an image index names each platform image's platform by its os and architecture")
    if parts[2] is not None and not (isinstance(parts[2], str) and parts[2]):
        raise ValueError("an image index names a platform's variant as text")
    return check_platform_name(_PLATFORM_SEPARATOR.join(part for part in parts if isinstance(part, str)))


def platform_images_in_index(document: object) -> list[PlatformImage]:
    """The platform images, sorted by digest, that ``document``, a raw image index already parsed, lists
    (``platform_images_of``). Raises ``ValueError`` as that function does."""
    digests = platform_digests_in_index(document)
    platforms: dict[str, str | None] = {}
    for entry in image_index_entries(document):
        digest = entry["digest"] if isinstance(entry.get("digest"), str) else None
        if digest not in digests:
            continue
        platform = _platform(entry)
        if platforms.setdefault(digest, platform) != platform:
            raise ValueError("an image index names each platform image with one platform")
    return [PlatformImage(digest, platforms[digest]) for digest in digests]


def platform_images_of(image_digest: str, index: bytes | None) -> list[PlatformImage]:
    """The platform images of the image of ``image_digest``, sorted by digest: those its raw image index ``index``
    lists, without its attestation manifests (``platform_digests_of``), each with the platform the index names for it;
    or, for an image pushed as a single manifest (``index`` None), the image itself, with no platform. Raises
    ``ValueError`` for an index ``platform_digests_of`` refuses, for one that names one platform image with two
    platforms, and for a platform whose name is not plain text of at most ``MAX_PLATFORM_LENGTH`` characters."""
    if index is None:
        return [PlatformImage(image_digest, None)]
    return platform_images_in_index(image_index_document(index))
