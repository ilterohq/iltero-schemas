"""Each container image scanner's report reader and the form a stage keeps its report in, side by side, so the two
never drift apart.

A stage keeps a report as canonical JSON (RFC 8785): ``kept_image_report`` gives those bytes from the report the
scanner wrote, and ``read_kept_image_report`` reads them back as a stage sends them, within
``KEPT_SCANNER_REPORT_LIMITS``. A reader of a record reads a kept report the second way only: the scanner's own
report is never sent.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

from iltero_schemas.canonical.common.encoding import canonical_bytes
from iltero_schemas.models.common.sent_documents import SentDocumentError, read_sent_document
from iltero_schemas.models.image.platform_manifest import PlatformManifestError, platform_manifest_of
from iltero_schemas.models.image.scanner_reports.common import ReportError
from iltero_schemas.models.image.scanner_reports.grype import (
    GrypeReport,
    kept_grype_image_report,
    read_grype_image_report,
)
from iltero_schemas.models.image.scanner_reports.grype_embedded import decoded
from iltero_schemas.models.image.scanner_reports.trivy import (
    TrivyReport,
    kept_trivy_image_report,
    read_trivy_image_report,
)
from iltero_schemas.models.image.scanner_rules.variants import IMAGE_SCANNER_RULES
from iltero_schemas.models.image.scanner_tools import ImageScannerTool
from iltero_schemas.models.image.sent_document_limits import KEPT_SCANNER_REPORT_LIMITS
from iltero_schemas.redaction.common.policy import RedactionPolicy
from iltero_schemas.redaction.common.problems import redaction_problems

__all__ = [
    "IMAGE_SCANNER_REPORT_READERS",
    "ImageScannerReportReader",
    "KeptReportAlreadyRead",
    "kept_image_report",
    "read_kept_image_report",
]


@dataclass(frozen=True)
class KeptReportAlreadyRead:
    """A kept report already read, as ``check_sent_document`` gives it: the ``report``, the ``digest`` and
    ``size_bytes`` of the register entry it was read as, and the redaction ``policy`` it was checked against. A reader
    of a record takes it in place of the report's bytes only when all three are the record's; the caller vouches that
    the report was read from the bytes of that digest."""

    report: TrivyReport | GrypeReport
    digest: str
    size_bytes: int
    policy: RedactionPolicy


@dataclass(frozen=True)
class ImageScannerReportReader:
    """How the contract keeps one scanner's report (``keep``, from the bytes the scanner wrote) and reads the kept form
    back (``read``)."""

    keep: Callable[[bytes], dict[str, Any]]
    read: Callable[[object], TrivyReport | GrypeReport]


IMAGE_SCANNER_REPORT_READERS: Mapping[str, ImageScannerReportReader] = MappingProxyType(
    {
        "grype": ImageScannerReportReader(keep=kept_grype_image_report, read=read_grype_image_report),
        "trivy": ImageScannerReportReader(keep=kept_trivy_image_report, read=read_trivy_image_report),
    }
)


def kept_image_report(tool: ImageScannerTool, report: bytes) -> bytes:
    """``report``, the bytes ``tool`` wrote, as a stage keeps them: the canonical JSON of the kept form. Raises
    ``ReportError`` for a report the reader cannot read whole."""
    return canonical_bytes(IMAGE_SCANNER_REPORT_READERS[tool].keep(report))


def read_kept_image_report(
    data: bytes, *, size_bytes: int, named_digest: str, policy: RedactionPolicy
) -> TrivyReport | GrypeReport:
    """The kept report in ``data``, sent as the register entry of ``size_bytes`` and ``named_digest``, read within
    ``KEPT_SCANNER_REPORT_LIMITS``. Raises ``ReportError`` for bytes that are not that entry or lie outside the
    limits, for a document in which the record's redaction ``policy`` would hide a value or a key, or would in the
    manifest a Grype report holds, and for a document that is not a kept report of a scanner of a container image."""
    try:
        document = read_sent_document(
            data, size_bytes=size_bytes, named_digest=named_digest, limits=KEPT_SCANNER_REPORT_LIMITS
        )
    except SentDocumentError as error:
        raise ReportError(str(error), error.reason) from None
    # The policy is checked before the model reads the document, so a key it would hide is refused as that, not as a
    # field the model does not have.
    if redaction_problems(policy, document, marks=[], anchors=[()], names=()).count:
        raise ReportError(
            "the kept report holds a value or a key the record's redaction policy would hide", "holds_a_redacted_value"
        )
    tool = document.get("tool") if isinstance(document, dict) else None
    reader = IMAGE_SCANNER_REPORT_READERS.get(tool) if isinstance(tool, str) else None
    if reader is None:
        raise ReportError("the document is not a kept report of a scanner of a container image")
    report = reader.read(document)
    embedded = IMAGE_SCANNER_RULES[report.tool].embedded_manifest(report)
    if embedded is not None:
        try:
            platform_manifest_of(
                decoded(embedded, "the kept report's manifest"),
                policy,
                "the manifest the kept Grype report holds",
            )
        except PlatformManifestError as error:
            raise ReportError(str(error), error.reason) from None
    return report
