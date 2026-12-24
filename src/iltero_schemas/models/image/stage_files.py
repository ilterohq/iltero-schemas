"""The files the plan stage of an image build, or of the scan of an image another party built, sends the server with
its record.

In a run the server opened, the stage sends the raw index of the image, each platform image's manifest, each package
counts document and each kept scanner report with its record (``Activity.named_documents``); a run the tool opened sends
none. A Trivy database's kept metadata file exists only in a run the tool opened, so it is not among them. Nor are the
stage's evaluation inputs: an input that is not given is not listed, so an empty result of the checks on these files
does not show that the evaluations read these findings.

The small files go first, in the order of ``sent_document_limits``, so a large report can never push the index or a
manifest past the stage's total. A file several scans name, such as one report, is sent once. A writer puts the files in
that order and splits them by the limits before a record exists (``sent_documents_within_limits``, ``split_by_limits``);
the server that receives them makes the same decision from the sizes the record's register names. A scan whose report
was larger than the stage may send, so is not sent, gives the reason ``platform_image_not_scanned``: a report the server
was not sent is a report that was not given.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.models.common.fields import OPENED_BY_THE_SERVER
from iltero_schemas.models.common.stage_sent_limits import split_by_limits
from iltero_schemas.models.image.sent_document_limits import sent_document_limits

if TYPE_CHECKING:
    from iltero_schemas.models.common.assertion import Stage
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.document_names import DocumentName
    from iltero_schemas.models.common.record_files import EvidenceRef

__all__ = ["sent_documents", "sent_documents_within_limits"]


def sent_documents(car: CAR, stage: Stage) -> list[tuple[DocumentName, EvidenceRef]]:
    """Each file ``stage`` sends with its record, by the name of its kind, in the order it sends them: the raw index,
    each manifest, each package counts document, then each report, and within a kind in the order the record names
    them; each file once. None for a run the tool opened, and for a stage that sends no scanner document."""
    if car.run.opened_by != OPENED_BY_THE_SERVER:
        return []
    named = ACTIVITIES[car.change.activity].named_documents(car).get(stage)
    if not named:
        return []
    kinds = list(sent_document_limits(car.change.activity, stage).documents)
    entries = {ref.ref_id: ref for ref in car.evidence_refs}
    sent: dict[str, tuple[DocumentName, EvidenceRef]] = {}
    for name in sorted(named, key=kinds.index):
        for ref_id in named[name]:
            sent.setdefault(ref_id, (name, entries[ref_id]))
    return list(sent.values())


def sent_documents_within_limits(car: CAR, stage: Stage) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """The ``ref_id`` of each file ``stage`` sends with its record, in the order it sends them, split into those within
    the limits of its activity and stage (``sent_document_limits``) and those over one, decided from the sizes the
    register names so the writer and the server decide the same: a file larger than the limit of its kind is over it,
    and so is a file that would take the files sent before it past the total. Values are counted only when a file is
    read, so a writer reads each file it sends first. A scan resting on a file over a limit was not read, so the
    Iltero CLI splits the files before it writes the record. A stage that sends no file gives ``((), ())``."""
    documents = sent_documents(car, stage)
    if not documents:
        return (), ()
    limits = sent_document_limits(car.change.activity, stage)
    return split_by_limits(limits, [(name, ref.ref_id, ref.size_bytes) for name, ref in documents])
