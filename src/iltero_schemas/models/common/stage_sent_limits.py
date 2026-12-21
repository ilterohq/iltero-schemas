"""What one stage may send with its record, and which of the files it sends are within that, for every change type.

A stage that sends documents has limits for each kind of document and for the bytes of all of them together. The
Iltero CLI that writes a record splits a stage's files by those limits before the record exists (``split_by_limits``),
and the server that receives the files splits them the same way from the record's register, so both decide alike which
files are over a limit. A verifier does not split them: it reads the files it is given.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.change_type import ActivityName
from iltero_schemas.models.common.document_names import DocumentName
from iltero_schemas.models.common.sent_documents import SentDocumentLimits

__all__ = ["StageSentLimits", "split_by_limits", "stage_sent_limits"]


@dataclass(frozen=True)
class StageSentLimits:
    """What one stage may send with its record: the limits of each kind of document, and the bytes of all of them
    together (the record itself keeps its own limit)."""

    documents: Mapping[DocumentName, SentDocumentLimits]
    max_stage_bytes: int


def stage_sent_limits(
    table: Mapping[tuple[ActivityName, Stage], StageSentLimits], activity: ActivityName, stage: Stage
) -> StageSentLimits:
    """The limits ``table`` holds for ``stage`` of a record of ``activity``. ``ValueError`` for a stage that sends no
    scanner document."""
    try:
        return table[(activity, stage)]
    except KeyError:
        raise ValueError(f"the {stage.value} stage of an {activity} record sends no scanner document") from None


def split_by_limits(
    limits: StageSentLimits, documents: Sequence[tuple[DocumentName, str, int]]
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """The keys of ``documents``, each a kind of document, a key and a size in bytes, split into those within ``limits``
    and those over one, decided from the sizes alone so the writer and the server decide the same: a file larger than
    the limit of its kind is over it, and so is a file that would take the files before it that were within the limits
    past the total. Each file is listed once, under a key of its own, and the order decides: the files sent first are
    the ones kept, so ``documents`` is in the order the stage sends them."""
    sent: list[str] = []
    over: list[str] = []
    total = 0
    for name, key, size in documents:
        if size > limits.documents[name].max_bytes or total + size > limits.max_stage_bytes:
            over.append(key)
            continue
        total += size
        sent.append(key)
    return tuple(sent), tuple(over)
