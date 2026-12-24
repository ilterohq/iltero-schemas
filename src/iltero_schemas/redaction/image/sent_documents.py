"""Checking the documents the plan stage of an image build or scan sends with its record.

The stage sends the raw index of the image, each platform image's manifest, each package counts document and each kept
scanner report (``models.image.stage_files.sent_documents``). Unlike the files of a change made with an IaC tool, none
of them is redacted afterwards: a reader refuses a file that holds anything the record's redaction policy would hide,
so the check gives nothing back about them. Each file is read with the reader of its kind, and a refusal is that
reader's fixed sentence, raised as the reader's own error, which is a ``SentDocumentError`` with the reason. A kept
scanner report is the one document the check gives back, as the ``KeptReportAlreadyRead`` a reader of the record can
take in place of reading the same bytes again.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from iltero_schemas.models.common.sent_documents import kind_of_sent_document
from iltero_schemas.models.image.naming import IMAGE_INDEX
from iltero_schemas.models.image.package_counts import read_package_counts
from iltero_schemas.models.image.platform_manifest import read_platform_manifest
from iltero_schemas.models.image.raw_index import read_image_index
from iltero_schemas.models.image.scanner_reports.readers import KeptReportAlreadyRead, read_kept_image_report
from iltero_schemas.models.image.stage_files import sent_documents
from iltero_schemas.redaction.common.policy import policy_from_document

if TYPE_CHECKING:
    from iltero_schemas.models.common.assertion import Stage
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.record_files import EvidenceRef

__all__ = ["check_sent_document"]


def check_sent_document(car: CAR, stage: Stage, entry: EvidenceRef, data: bytes) -> KeptReportAlreadyRead | None:
    """Read ``data``, received as the register ``entry`` that ``stage`` sends with its record, with the reader of its
    kind, against the record's redaction policy; it checks that one file alone, not the stage's total
    (``sent_documents_within_limits``), nor an index against the platform images the record names
    (``image_scan_problems``). Raises ``SentDocumentError``, with the reason, when the entry is not one the stage sends,
    and, as the error of the reader of its kind (an ``ImageIndexError`` for an index, which also names the platform
    images it lists when it could be read), for a document that is not that entry, lies outside its limits, is not a
    document of its kind, or holds a value or a key the policy would hide. Call only on a record whose structure holds
    (``check_structure``). Gives the ``KeptReportAlreadyRead`` of a kept scanner report, and None for the other
    kinds."""
    name = kind_of_sent_document(sent_documents(car, stage), entry)
    policy = policy_from_document(car.redaction_policy)
    if name == IMAGE_INDEX:
        read_image_index(data, size_bytes=entry.size_bytes, named_digest=entry.digest, policy=policy)
        return None
    if name == "platform_manifest":
        read_platform_manifest(data, size_bytes=entry.size_bytes, named_digest=entry.digest, policy=policy)
        return None
    if name == "package_counts":
        read_package_counts(data, size_bytes=entry.size_bytes, named_digest=entry.digest, policy=policy)
        return None
    report = read_kept_image_report(data, size_bytes=entry.size_bytes, named_digest=entry.digest, policy=policy)
    return KeptReportAlreadyRead(report, entry.digest, entry.size_bytes, policy)
