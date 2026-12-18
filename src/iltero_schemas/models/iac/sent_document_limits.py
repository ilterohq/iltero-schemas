"""The limits of the documents a stage that reads scanner reports sends with its record, chosen by the activity and the
stage (``sent_document_limits``), so the Iltero CLI that writes them, the server that receives them and a verifier that
reads them decide alike."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.change_type import IAC_CHANGE_ACTIVITY, IAC_RUNTIME_CHECK_ACTIVITY, ActivityName
from iltero_schemas.models.common.document_names import DocumentName
from iltero_schemas.models.common.sent_documents import SentDocumentLimits
from iltero_schemas.models.common.size_limits import MEBIBYTE

__all__ = ["StageSentLimits", "sent_document_limits"]


@dataclass(frozen=True)
class StageSentLimits:
    """What one stage may send with its record: the limits of each kind of document, and the bytes of all of them
    together (the record itself keeps its own limit)."""

    documents: Mapping[DocumentName, SentDocumentLimits]
    max_stage_bytes: int


# The plan stage of a change made with an IaC tool. A whole plan of a change of about nine hundred resources, at about
# 6.5 KiB and 20 bytes a value per resource (a hidden fixed value is a marker of about 80 bytes and 4 values), fits the
# plan's limits; a larger change's plan is over them. A scanner's report and its observations, at about 24 bytes a
# value, fill 2 MiB at about 90,000 values. Each value limit leaves room above that and bounds the memory a hostile file
# of that size can take.
_PLAN_STAGE = StageSentLimits(
    documents=MappingProxyType(
        {
            "redacted_plan": SentDocumentLimits(max_bytes=6 * MEBIBYTE, max_values=400_000),
            "scanner_report": SentDocumentLimits(max_bytes=2 * MEBIBYTE, max_values=120_000),
            "scanner_observations": SentDocumentLimits(max_bytes=2 * MEBIBYTE, max_values=120_000),
        }
    ),
    max_stage_bytes=12 * MEBIBYTE,
)
# The runtime stage of a runtime check, which sends the one report it read, as it kept it, and the observations read
# from it, and no plan. Measured on a derived report of the most findings a report may list (25,000, each of a mapped
# check about one RDS instance named by 63 characters, the longest the cloud allows): the kept report is 10,000,001
# bytes and 475,001 values, its observations 9,675,604 bytes and 300,022 values. Each byte limit is 12 MiB, above that
# with room for longer names, each value limit above the measured values by a quarter, and the stage's total holds
# both measured files (19.8 MiB) with room. The total is also the sum of the two limits, so it can never refuse a
# document within the limit of its own kind.
_RUNTIME_STAGE = StageSentLimits(
    documents=MappingProxyType(
        {
            "scanner_report": SentDocumentLimits(max_bytes=12 * MEBIBYTE, max_values=600_000),
            "scanner_observations": SentDocumentLimits(max_bytes=12 * MEBIBYTE, max_values=400_000),
        }
    ),
    max_stage_bytes=24 * MEBIBYTE,
)
_LIMITS: Mapping[tuple[ActivityName, Stage], StageSentLimits] = MappingProxyType(
    {
        (IAC_CHANGE_ACTIVITY, Stage.PLAN): _PLAN_STAGE,
        (IAC_RUNTIME_CHECK_ACTIVITY, Stage.RUNTIME): _RUNTIME_STAGE,
    }
)


def sent_document_limits(activity: ActivityName, stage: Stage) -> StageSentLimits:
    """The limits of the documents ``stage`` of a record of ``activity`` sends with its record. ``ValueError`` for a
    stage that sends no scanner document."""
    try:
        return _LIMITS[(activity, stage)]
    except KeyError:
        raise ValueError(f"the {stage.value} stage of an {activity} record sends no scanner document") from None
