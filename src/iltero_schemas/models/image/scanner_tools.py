"""The scanners a container image build or deploy may name.

A scanner of this kind, such as Grype, reads the packages of a built image
and the vulnerabilities known for them. Every place in the contract that names
a scanner of a container image build or deploy uses this one list. It imports nothing from the
package, so the list of every scanner (``models.common.scanners``) can be built
from it without an import cycle.
"""

from __future__ import annotations

from typing import Final, Literal, get_args

__all__ = ["GRYPE", "IMAGE_SCANNER_TOOLS", "ImageScannerTool", "TRIVY"]

ImageScannerTool = Literal["grype", "trivy"]
# The same names as a tuple, in the order the type lists them.
IMAGE_SCANNER_TOOLS: tuple[ImageScannerTool, ...] = get_args(ImageScannerTool)
# Each scanner by name, for the rules that apply to one of them.
GRYPE: Final[ImageScannerTool] = "grype"
TRIVY: Final[ImageScannerTool] = "trivy"
