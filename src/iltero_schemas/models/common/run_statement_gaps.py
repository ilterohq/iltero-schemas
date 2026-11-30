"""What a run statement says a run left undone or refused, and the order of the stages every list of it keeps.

The gaps are part of the run statement's predicate (``run_statement.RunClosePredicate``). They are read as strictly as
the rest of it: every field is required, nothing else is accepted, and every list is bounded and sorted.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from typing import Annotated, Literal

from pydantic import Field, model_validator

from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.bundle import MAX_BUNDLE_ASSERTIONS
from iltero_schemas.models.common.car import MAX_EVIDENCE_REFS
from iltero_schemas.models.common.document_names import DocumentName
from iltero_schemas.models.common.fields import RUN_STAGES, AssertionId, Digest, Identifier, ReasonCode, RunStage
from iltero_schemas.models.common.units_file import MAX_UNITS

# The most records a stage of one unit may have uploaded, accepted or not: far more than the re-runs of one stage.
MAX_UPLOADS_PER_STAGE = 64
# The most uploads one run may have refused: every stage of every unit at its upload limit.
MAX_REFUSED_UPLOADS = MAX_UNITS * len(RUN_STAGES) * MAX_UPLOADS_PER_STAGE
# Why a document a stage sends beside its record was never accepted: the server kept no copy of it, or refused it.
DocumentNotAcceptedReason = Literal["not_received", "refused"]


def in_lifecycle_order(stages: Sequence[str]) -> bool:
    """Whether ``stages`` are in the order of the lifecycle, each once."""
    positions = [RUN_STAGES.index(stage) for stage in stages]
    return all(earlier < later for earlier, later in zip(positions, positions[1:], strict=False))


class UnansweredResult(StrictModel):
    """A result the run required at a stage that accepted a record: a required assertion of the stage that the record
    that counts there holds no evaluation of, for any subject. An evaluation of any status, ``not_evaluated``
    included, answers it. The unit, the stage and the assertion."""

    unit: Identifier
    stage: RunStage
    assertion: AssertionId


class StageNeverAccepted(StrictModel):
    """A stage the run expects of a unit for which the server accepted no record."""

    unit: Identifier
    stage: RunStage


class RefusedRecord(StrictModel):
    """A record the server read and refused: the unit and stage whose token it came with, the digest of its canonical
    JSON, a reason code, and the version of the contract the server had installed when it refused it. In an image build
    or deploy run the unit is the record's own, which the run's units name."""

    unit: Identifier
    stage: RunStage
    digest: Digest
    reason: ReasonCode
    contract_version: Identifier


class RefusedUpload(StrictModel):
    """An upload the server refused before it read it as a record: the unit its token named (null only when the
    server refused it before any unit was known), the stage, the digest of the bytes received and a reason code.

    The reason ``upload_budget_exceeded`` says this upload and every later upload of the run were refused, and the
    later ones are not listed: after it, ``refused_uploads`` and ``refused_records`` may be incomplete, while
    ``stages_never_accepted``, ``documents_never_accepted`` and ``unanswered_results`` stay complete."""

    unit: Identifier | None
    stage: RunStage
    digest: Digest
    reason: ReasonCode


class DocumentNeverAccepted(StrictModel):
    """A document other than the record that a stage which accepted a record was to send beside it, and which the
    server never accepted, as the server states it: the unit, the stage, the document's name, the ``ref_id`` of the
    entry of the record's evidence register the record names it by (``Activity.named_documents``; null for a required
    document, which the record names no entry for), why, and the digest of the bytes received when it was refused: of
    the last copy refused, when it was refused more than once. A document refused and later accepted is not listed.

    ``not_received``: the server kept no copy of it; after ``upload_budget_exceeded``, this includes a document refused
    for the budget. ``refused``: the server refused it, and ``received_digest`` names what it received. The digest is
    set exactly when the reason is ``refused``."""

    unit: Identifier
    stage: RunStage
    document: DocumentName
    evidence_ref: Identifier | None
    reason: DocumentNotAcceptedReason
    received_digest: Digest | None

    @model_validator(mode="after")
    def _digest_of_a_refused_document(self) -> DocumentNeverAccepted:
        if (self.received_digest is not None) != (self.reason == "refused"):
            raise ValueError(
                "a document never accepted names the digest of the bytes received exactly when the server refused it"
            )
        return self


def _stage_key(unit: str | None, stage: str) -> tuple[str, int]:
    """The sort key of an entry by unit, then stage in the order of the lifecycle; an entry with no unit sorts first."""
    return unit or "", RUN_STAGES.index(stage)


def _sorted_once(keys: Sequence[tuple[str | int, ...]]) -> bool:
    """Whether ``keys`` are in increasing order, each once."""
    return all(earlier < later for earlier, later in zip(keys, keys[1:], strict=False))


class Gaps(StrictModel):
    """What the run left undone or refused.

    ``stages_never_accepted`` names, for every unit, each expected stage that accepted no record, and only those.
    ``unanswered_results`` and ``documents_never_accepted`` cover only stages that accepted a record: a stage that
    accepted none is a stage never accepted, whatever it required. Every gap names a unit of the run and an expected
    stage, but a refused upload the server refused before any unit was known, which names no unit. Each list names each
    entry once, sorted by unit (an entry with no unit first), then stage in the order of the lifecycle, then assertion
    id, document and its evidence register entry, or digest. No refused record or refused upload names the digest of a
    record any stage accepted or of an upload that conflicted: the server takes an upload of a record it already
    accepted as that record again, never as a refusal.
    """

    unanswered_results: Annotated[
        list[UnansweredResult], Field(max_length=MAX_UNITS * len(RUN_STAGES) * MAX_BUNDLE_ASSERTIONS)
    ]
    stages_never_accepted: Annotated[list[StageNeverAccepted], Field(max_length=MAX_UNITS * len(RUN_STAGES))]
    documents_never_accepted: Annotated[list[DocumentNeverAccepted], Field(max_length=MAX_UNITS * MAX_EVIDENCE_REFS)]
    refused_records: Annotated[list[RefusedRecord], Field(max_length=MAX_REFUSED_UPLOADS)]
    refused_uploads: Annotated[list[RefusedUpload], Field(max_length=MAX_REFUSED_UPLOADS)]

    @model_validator(mode="after")
    def _sorted_each_once(self) -> Gaps:
        lists: dict[str, list[tuple[str | int, ...]]] = {
            "unanswered_results": [(*_stage_key(g.unit, g.stage), g.assertion) for g in self.unanswered_results],
            "stages_never_accepted": [_stage_key(g.unit, g.stage) for g in self.stages_never_accepted],
            "documents_never_accepted": [
                (*_stage_key(g.unit, g.stage), g.document, g.evidence_ref or "") for g in self.documents_never_accepted
            ],
            "refused_records": [(*_stage_key(g.unit, g.stage), g.digest) for g in self.refused_records],
            "refused_uploads": [(*_stage_key(g.unit, g.stage), g.digest) for g in self.refused_uploads],
        }
        for name, keys in lists.items():
            if not _sorted_once(keys):
                raise ValueError(
                    f"{name} names each entry once, sorted by unit, then stage in the order of the lifecycle, then "
                    "assertion id, document and its evidence register entry, or digest"
                )
        return self

    @property
    def refusals(self) -> list[RefusedRecord | RefusedUpload]:
        """Every refused record and refused upload, in that order."""
        return [*self.refused_records, *self.refused_uploads]


def check_gaps(
    gaps: Gaps,
    *,
    units: Collection[str],
    expected: Collection[str],
    accepting: Collection[tuple[str, str]],
    accepted_or_conflicting: Collection[str],
    required: Mapping[str, Collection[str]],
    named: Mapping[str, Collection[str]],
) -> None:
    """Raise ``ValueError`` unless ``gaps`` are those of a run of ``units`` that expects the stages ``expected``:
    every gap names a unit and an expected stage (a refused upload may name no unit), the stages never accepted are
    exactly the expected stages of each unit that are not in ``accepting``, the stages that accepted a record,
    unanswered results and documents never accepted are of those stages, each such document is one of ``required``,
    the stage's required documents other than the record, or of ``named``, the documents the record may name beside
    them, by stage, naming its evidence register entry exactly when it is a named one, and nothing of
    ``accepted_or_conflicting``, the digests accepted or conflicting, is also refused."""
    gap_stages: list[tuple[str | None, str]] = [
        (gap.unit, gap.stage)
        for gap in [
            *gaps.unanswered_results,
            *gaps.stages_never_accepted,
            *gaps.documents_never_accepted,
            *gaps.refusals,
        ]
    ]
    # A refused upload with no unit skips the unit check: the server refused it before any unit was known.
    if any((unit is not None and unit not in units) or stage not in expected for unit, stage in gap_stages):
        raise ValueError("a run statement's gaps name units of the run and stages it expects only")
    never = {(unit, stage) for unit in units for stage in expected} - set(accepting)
    if {(gap.unit, gap.stage) for gap in gaps.stages_never_accepted} != never:
        raise ValueError("stages_never_accepted names exactly the expected stages of each unit that accepted no record")
    if any((gap.unit, gap.stage) not in accepting for gap in gaps.unanswered_results):
        raise ValueError("unanswered_results names results of stages that accepted a record only")
    if any((gap.unit, gap.stage) not in accepting for gap in gaps.documents_never_accepted):
        raise ValueError("documents_never_accepted names documents of stages that accepted a record only")
    documents = gaps.documents_never_accepted
    if any(gap.document not in {*required.get(gap.stage, ()), *named.get(gap.stage, ())} for gap in documents):
        raise ValueError(
            "documents_never_accepted names only documents other than the record that the run's activity sends at "
            "the stage; a record never accepted is a stage never accepted or a refused record"
        )
    if any((gap.evidence_ref is not None) != (gap.document in named.get(gap.stage, ())) for gap in documents):
        raise ValueError(
            "a document never accepted names its evidence register entry exactly when the record names it beside the "
            "stage's required documents"
        )
    if set(accepted_or_conflicting) & {refused.digest for refused in gaps.refusals}:
        raise ValueError("an upload the server refused is never a record it accepted or one that conflicted")
