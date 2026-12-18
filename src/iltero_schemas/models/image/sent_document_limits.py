"""The limits of the documents a stage that scans a container image sends with its record.

Each limit is at least four times the size measured on the largest image captured, a 2.5 GB data science image of 45
layers with about 3,100 packages, whose Trivy report lists 3,035 findings and whose Grype report lists 2,450 found and
608 suppressed. A scanner's own report is never sent: only the form a stage keeps it in.
"""

from __future__ import annotations

from iltero_schemas.models.common.sent_documents import SentDocumentLimits

__all__ = [
    "KEPT_SCANNER_REPORT_LIMITS",
    "PACKAGE_COUNTS_LIMITS",
    "PLATFORM_MANIFEST_LIMITS",
    "TRIVY_DATABASE_METADATA_LIMITS",
]

# A kept scanner report (``ImageScannerReport``). Measured on that image: Trivy's kept report is 980,636 bytes and
# 43,008 values, Grype's 1,265,903 bytes and 49,078 values, as the reader counts them.
KEPT_SCANNER_REPORT_LIMITS = SentDocumentLimits(max_bytes=6 * 1024 * 1024, max_values=200_000)
# A package counts document (``PackageCounts``). Measured on that image: 482 bytes and 29 values.
PACKAGE_COUNTS_LIMITS = SentDocumentLimits(max_bytes=16 * 1024, max_values=1_024)
# A platform image's manifest, kept as the registry gave it. Measured on that image: 8,813 bytes and 188 values.
PLATFORM_MANIFEST_LIMITS = SentDocumentLimits(max_bytes=64 * 1024, max_values=4_096)
# A Trivy database's kept metadata (``TrivyDatabaseMetadata``). Measured on the captured databases: 121 bytes and 5
# values.
TRIVY_DATABASE_METADATA_LIMITS = SentDocumentLimits(max_bytes=4 * 1024, max_values=64)
