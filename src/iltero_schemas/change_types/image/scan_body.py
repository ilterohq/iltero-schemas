"""What the rules over vulnerability scans read of an image: the four fields an image build and a scan of an image
another party built share.

The scan rules (``vulnerability_scan_checks``, ``vulnerability_scan_problems``, ``scanner_reports_results`` and
``stated_scan_settings``) read only these fields, so each takes a ``ScannedImage`` and applies unchanged to the body of
an ``image_build`` record and to that of an ``external_image_scan`` record.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from iltero_schemas.models.image.vulnerability_scans import VulnerabilityScans

__all__ = ["ScannedImage"]


class _HasDigest(Protocol):
    """An image reference that names its image by a digest."""

    @property
    def digest(self) -> str: ...


class ScannedImage(Protocol):
    """The body of a record of a run that scans an image: its digest, the digest of each platform image, the raw index
    that lists them, and its vulnerability scans."""

    @property
    def image(self) -> _HasDigest: ...

    @property
    def platform_digests(self) -> list[str]: ...

    @property
    def index_evidence_ref(self) -> str | None: ...

    @property
    def vulnerability_scans(self) -> VulnerabilityScans | None: ...
