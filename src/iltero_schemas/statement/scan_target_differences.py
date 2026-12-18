"""How the image a record of an external image scan names differs from the image its run statement signs, for
``differences.compare_record``.

The server opens a scan run for one image, repository and digest, and signs it in the run's settings
(``RunSettings.scanned_image``). A record whose scan names another image than the settings differs, so the statement
never holds for a scan of a substituted image.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from iltero_schemas.change_types.image.scan import ExternalImageScan
from iltero_schemas.statement.reasons import ANOTHER_SCANNED_IMAGE

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.run_statement import RunSettings

__all__ = ["Finding", "scan_target_differences"]

# A difference: its code and its sentence.
Finding = tuple[str, str]


def scan_target_differences(car: CAR, settings: RunSettings) -> list[Finding]:
    """The difference of the image the record names as the one it scanned from the image ``settings`` name; nothing
    for a record that is not of an external image scan."""
    scan = car.change
    if isinstance(scan, ExternalImageScan) and scan.image != settings.scanned_image:
        return [(ANOTHER_SCANNED_IMAGE, "the record's scanned image is not the one the run was opened to scan")]
    return []
