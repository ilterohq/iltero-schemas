"""The kept report of a scanner of a container image: one variant per scanner, told apart by its ``tool``."""

from __future__ import annotations

from iltero_schemas.models.image.scanner_reports.grype import GrypeReport
from iltero_schemas.models.image.scanner_reports.trivy import TrivyReport

__all__ = ["KeptImageReport"]

KeptImageReport = TrivyReport | GrypeReport
