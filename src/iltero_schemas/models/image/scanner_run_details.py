"""The run details of an image scanner, as one named model rather than the generic one with the tools filled in."""

from __future__ import annotations

from iltero_schemas.models.common.scanner_run_details import ScannerRunDetails
from iltero_schemas.models.image.scanner_tools import ImageScannerTool

__all__ = ["ImageScannerRunDetails"]


class ImageScannerRunDetails(ScannerRunDetails[ImageScannerTool]):
    """The scanner of a container image that ran, who ran it and, when the Iltero CLI ran it, what ran and where."""
