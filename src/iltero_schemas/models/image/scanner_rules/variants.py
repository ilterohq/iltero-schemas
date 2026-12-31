"""The table of the rules of each scanner of a container image."""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

from iltero_schemas.models.image.scanner_rules.common import ImageScannerRules
from iltero_schemas.models.image.scanner_rules.grype import GRYPE_RULES
from iltero_schemas.models.image.scanner_rules.trivy import TRIVY_RULES
from iltero_schemas.models.image.scanner_tools import GRYPE, TRIVY

__all__ = ["IMAGE_SCANNER_RULES"]

# Keyed by the scanner's name, with one entry for each of ``IMAGE_SCANNER_TOOLS``.
IMAGE_SCANNER_RULES: Mapping[str, ImageScannerRules] = MappingProxyType({GRYPE: GRYPE_RULES, TRIVY: TRIVY_RULES})
