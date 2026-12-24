"""When a scan run counts as having read every platform image, so the server and a verifier derive it alike."""

from __future__ import annotations

from collections.abc import Sequence

from iltero_schemas.models.image.cited_scans import PlatformImageScans
from iltero_schemas.models.image.vulnerability_markers import CANNOT_DECIDE

__all__ = ["read_every_platform_image_decided"]


def read_every_platform_image_decided(platform_images: Sequence[PlatformImageScans]) -> bool:
    """Whether a scan run read every one of its ``platform_images`` and none of the scans it kept says it cannot decide:
    each platform image has at least one kept scan (it does not hold the marker ``platform_image_not_scanned``), and no
    kept scan gives a reason that nothing fills (``CANNOT_DECIDE``), such as a database whose build time is not
    stated."""
    for platform_image in platform_images:
        if not isinstance(platform_image.scans, list):
            return False
        if any(reason in CANNOT_DECIDE for scan in platform_image.scans for reason in scan.reasons):
            return False
    return True
