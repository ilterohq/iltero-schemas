"""The limits of the documents a stage that scans a container image sends with its record, chosen by the activity and
the stage (``sent_document_limits``), so the Iltero CLI that writes them, the server that receives them and a verifier
that reads them decide alike.

Each limit is at least four times the size measured on the largest image captured, a 2.5 GB data science image of 45
layers with about 3,100 packages, whose Trivy report lists 3,035 findings and whose Grype report lists 2,450 found and
608 suppressed. A scanner's own report is never sent: only the form a stage keeps it in.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.change_type import EXTERNAL_IMAGE_SCAN_ACTIVITY, IMAGE_BUILD_ACTIVITY, ActivityName
from iltero_schemas.models.common.sent_documents import SentDocumentLimits
from iltero_schemas.models.common.size_limits import MEBIBYTE
from iltero_schemas.models.common.stage_sent_limits import StageSentLimits, stage_sent_limits
from iltero_schemas.models.image.naming import IMAGE_INDEX, MAX_INDEX_BYTES, MAX_PLATFORM_DIGESTS
from iltero_schemas.models.image.scanner_tools import IMAGE_SCANNER_TOOLS

__all__ = [
    "IMAGE_INDEX_LIMITS",
    "KEPT_SCANNER_REPORT_LIMITS",
    "MOST_FILES_AN_IMAGE_STAGE_SENDS",
    "PACKAGE_COUNTS_LIMITS",
    "PLATFORM_MANIFEST_LIMITS",
    "TRIVY_DATABASE_METADATA_LIMITS",
    "sent_document_limits",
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
# A raw image index, kept as the pipeline gave it. The byte limit is the one a reader refuses an index above before
# parsing it. Captured indexes hold at most 37 values for two platforms, so a value limit of 16,384 leaves room for the
# most platforms an index lists and their attestation manifests.
IMAGE_INDEX_LIMITS = SentDocumentLimits(max_bytes=MAX_INDEX_BYTES, max_values=16_384)
# The greatest number of files the plan stage of an image build or scan sends: the raw index, and for each platform
# image one report of each scanner, its manifest and its package counts document.
MOST_FILES_AN_IMAGE_STAGE_SENDS = 1 + MAX_PLATFORM_DIGESTS * (len(IMAGE_SCANNER_TOOLS) + 1 + 1)
# The most bytes all the files of the plan stage of an image build or scan may have together: the raw index, every
# manifest, every package counts document and every kept report, as the register names their sizes. It bounds what a
# server holds in memory for one stage. The files come in the order of the documents below, the small ones first, so a
# large report can never push the index or a manifest out of the total.
_IMAGE_PLAN_STAGE_BYTES = 12 * MEBIBYTE
# The plan stage of an image build, and of the scan of an image another party built, which keeps its files the same way.
# The documents are listed in the order the stage sends them.
_IMAGE_PLAN_STAGE = StageSentLimits(
    documents=MappingProxyType(
        {
            IMAGE_INDEX: IMAGE_INDEX_LIMITS,
            "platform_manifest": PLATFORM_MANIFEST_LIMITS,
            "package_counts": PACKAGE_COUNTS_LIMITS,
            "image_scanner_report": KEPT_SCANNER_REPORT_LIMITS,
        }
    ),
    max_stage_bytes=_IMAGE_PLAN_STAGE_BYTES,
)
_LIMITS: Mapping[tuple[ActivityName, Stage], StageSentLimits] = MappingProxyType(
    {
        (IMAGE_BUILD_ACTIVITY, Stage.PLAN): _IMAGE_PLAN_STAGE,
        (EXTERNAL_IMAGE_SCAN_ACTIVITY, Stage.PLAN): _IMAGE_PLAN_STAGE,
    }
)


def sent_document_limits(activity: ActivityName, stage: Stage) -> StageSentLimits:
    """The limits of the documents ``stage`` of a record of ``activity`` sends with its record. ``ValueError`` for a
    stage that sends no scanner document."""
    return stage_sent_limits(_LIMITS, activity, stage)
