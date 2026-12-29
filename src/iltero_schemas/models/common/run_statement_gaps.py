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
from iltero_schemas.models.common.change_type import ActivityName
from iltero_schemas.models.common.document_names import DocumentName
from iltero_schemas.models.common.fields import (
    MOST_STAGES_OF_AN_ACTIVITY,
    RUN_STAGES,
    AssertionId,
    Digest,
    Identifier,
    ReasonCode,
    RunStage,
    Timestamp,
    UnitName,
)
from iltero_schemas.models.common.scanner_results_refusals import (
    SCANNER_RESULTS_REFUSAL_PLACES,
    SCANNER_RESULTS_REFUSALS,
)
from iltero_schemas.models.common.units_file import MAX_UNITS

__all__ = [
    "DocumentNeverAccepted",
    "DocumentNotAcceptedReason",
    "Gaps",
    "MAX_UPLOADS_PER_STAGE",
    "MAX_UPLOADS_REFUSED_OR_NOT_CHECKED",
    "NOT_CHECKED_IS_NOT_REFUSED",
    "RecordNotChecked",
    "RecordNotCheckedReason",
    "RefusedRecord",
    "RefusedUpload",
    "StageNeverAccepted",
    "UPLOAD_BUDGET_EXCEEDED",
    "UnansweredResult",
    "UploadBudgetExceeded",
    "check_gaps",
    "check_not_checked_is_not_refused_without_units",
    "check_scanner_results_refusals",
    "in_lifecycle_order",
]

# The most records a stage of one unit may have uploaded, accepted or not: far more than the re-runs of one stage.
MAX_UPLOADS_PER_STAGE = 64
# The most refused records, refused uploads and records not checked one run statement lists together, which is every
# stage of every unit at its upload limit; a server's upload budget for one run must allow no more.
MAX_UPLOADS_REFUSED_OR_NOT_CHECKED = MAX_UNITS * MOST_STAGES_OF_AN_ACTIVITY * MAX_UPLOADS_PER_STAGE
# The reason a server gives for an upload past the run's upload budget. A run statement names that upload in
# ``Gaps.upload_budget_exceeded``, never in a list of refusals.
UPLOAD_BUDGET_EXCEEDED = "upload_budget_exceeded"
# Why the server could not check a record it received: ``check_did_not_finish`` when its check failed after its retries,
# was stopped, or passed its time limit; ``run_ended_before_check`` when the run was closed or abandoned while the
# record was still waiting to be checked.
RecordNotCheckedReason = Literal["check_did_not_finish", "run_ended_before_check"]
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

    unit: UnitName
    """The unit whose record left a required assertion unanswered."""
    stage: RunStage
    """The stage at which the required assertion was not answered."""
    assertion: AssertionId
    """The id of the required assertion that the record that counts at the stage holds no evaluation of, for any
    subject."""


class StageNeverAccepted(StrictModel):
    """A stage the run expects of a unit for which the server accepted no record. The unit is null exactly when the run
    holds no unit: each expected stage is then listed once, with no unit."""

    unit: UnitName | None
    """The unit that accepted no record at the stage; null exactly when the run holds no unit."""
    stage: RunStage
    """The expected stage for which the server accepted no record."""


class RefusedRecord(StrictModel):
    """A record the server read and refused: its unit, the stage whose token it came with, the digest of its canonical
    JSON, a reason code, and the version of the contract the server had installed when it refused it.

    The unit is the one the record's token named. When the token named none, as in an image build or deploy run, it is
    the unit the record names for itself if the run's units hold it, and null otherwise: a unit only a refused record
    names is never stated."""

    unit: UnitName | None
    """The unit the refused record's token named, or, when the token named none, the unit the record names for itself
    if it is one of the run's units; null otherwise."""
    stage: RunStage
    """The stage whose token the refused record came with."""
    digest: Digest
    """The digest of the refused record's canonical JSON."""
    reason: ReasonCode
    """A short code naming why the server refused the record; never ``upload_budget_exceeded``."""
    contract_version: Identifier
    """The version of the contract package the server had installed when it refused the record."""


class RefusedUpload(StrictModel):
    """An upload the server refused before it read it as a record: the unit its token named (null when the token named
    none), the stage, the digest of the bytes received and a reason code."""

    unit: UnitName | None
    """The unit the upload's token named; null when the token named none."""
    stage: RunStage
    """The stage whose token the refused upload came with."""
    digest: Digest
    """The digest of the bytes the server received."""
    reason: ReasonCode
    """A short code naming why the server refused the upload; never ``upload_budget_exceeded``."""


class RecordNotChecked(StrictModel):
    """A record the server received and could not check, so it neither accepted nor refused it: its unit, the stage
    whose token it came with, the digest of its canonical JSON and why it was not checked. A run statement never
    counts a stage as accepted through such a record, and never lists it as refused at the same unit and stage. In a
    run whose upload tokens name no unit, an entry that names no unit is at every unit of its stage.

    ``check_did_not_finish``: the server's check of the record failed after its retries, was stopped, or passed its time
    limit. ``run_ended_before_check``: the run was closed or abandoned while the record was still waiting to be
    checked. The unit follows the rule for a refused record: the one the record's token named, or, when the token named
    none, the unit the record names for itself if the run's units hold it, and null otherwise."""

    unit: UnitName | None
    """The unit the record's token named, or, when the token named none, the unit the record names for itself if it
    is one of the run's units; null otherwise."""
    stage: RunStage
    """The stage whose token the record came with."""
    digest: Digest
    """The digest of the record's canonical JSON."""
    reason: RecordNotCheckedReason
    """Why the server could not check the record: ``check_did_not_finish``, its check failed after its retries, was
    stopped or passed its time limit; ``run_ended_before_check``, the run ended while the record waited to be
    checked."""


class DocumentNeverAccepted(StrictModel):
    """A document other than the record that a stage which accepted a record was to send beside it, and which the server
    never accepted, as the server states it: the unit, the stage, the document's name, the ``ref_id`` of the entry of
    the record's evidence register the record names it by (null for a required document, which the record names no entry
    for), why, and the digest of the bytes received when it was refused: of the last copy refused, when it was refused
    more than once. A document refused and later accepted is not listed.

    ``not_received``: the server kept no copy of it; once the run's upload budget was exceeded (the gaps'
    ``upload_budget_exceeded``), this includes a document refused for the budget. ``refused``: the server refused it,
    and ``received_digest`` names what it received. The digest is set exactly when the reason is ``refused``."""

    unit: UnitName
    """The unit the document belongs to."""
    stage: RunStage
    """The stage that was to send the document."""
    document: DocumentName
    """The name of the document that was never accepted."""
    evidence_ref: Identifier | None
    """The ``ref_id`` of the entry in the record's evidence register that names the document; null for a required
    document, which the record names no entry for."""
    reason: DocumentNotAcceptedReason
    """Why the document was never accepted: ``not_received``, the server kept no copy of it, which includes a document
    refused after the run's upload budget was exceeded; ``refused``, the server refused the copy it received."""
    received_digest: Digest | None
    """The digest of the bytes the server received and refused, of the last copy when it refused several; set exactly
    when the reason is ``refused``."""

    @model_validator(mode="after")
    def _digest_of_a_refused_document(self) -> DocumentNeverAccepted:
        if (self.received_digest is not None) != (self.reason == "refused"):
            raise ValueError(
                "a document never accepted names the digest of the bytes received exactly when the server refused it"
            )
        return self


class UploadBudgetExceeded(StrictModel):
    """The upload that exceeded the run's upload budget, the most uploads the server takes for one run before it refuses
    the rest: the stage and the unit its token named (null when the token named none), when the server received it, by
    the server's clock, and the digest of the bytes received.

    This upload and every later upload of the run were refused, and none of them is listed: after it, the run
    statement's lists of refused records and refused uploads may be incomplete, while its lists of records not checked
    (the server received each such record within its budget), stages never accepted, documents never accepted and
    unanswered results stay complete."""

    stage: RunStage
    """The stage whose token the upload that went over the budget came with."""
    unit: UnitName | None
    """The unit the upload's token named; null when the token named none."""
    received_at: Timestamp
    """When the server received the upload, by the server's clock."""
    received_digest: Digest
    """The digest of the bytes the server received."""


# Why a statement is refused that lists the same bytes as not checked and as refused at one unit and stage.
NOT_CHECKED_IS_NOT_REFUSED = (
    "a record the server could not check is never also listed as refused at the same unit and stage"
)


def _stage_key(unit: str | None, stage: str) -> tuple[str, int]:
    """The sort key of an entry by unit, then stage in the order of the lifecycle; an entry with no unit sorts first."""
    return unit or "", RUN_STAGES.index(stage)


def _sorted_once(keys: Sequence[tuple[str | int, ...]]) -> bool:
    """Whether ``keys`` are in increasing order, each once."""
    return all(earlier < later for earlier, later in zip(keys, keys[1:], strict=False))


class Gaps(StrictModel):
    """What the run left undone or refused.

    ``stages_never_accepted`` names, for every unit, each expected stage that accepted no record, and only those; for
    a run that holds no unit, each expected stage once with no unit.
    ``unanswered_results`` and ``documents_never_accepted`` cover only stages that accepted a record: a stage that
    accepted none is a stage never accepted, whatever it required. Every gap names an expected stage and a unit of the
    run, but a refusal, a record not checked, the upload that exceeded the run's upload budget, and a stage never
    accepted of a run that holds no unit may name no unit. Each list names each
    entry once, sorted by unit (an entry with no unit first), then stage in the order of the lifecycle, then assertion
    id, document and its evidence register entry, or digest. No refused record or refused upload names the digest of a
    record any stage accepted or of an upload that conflicted: the server takes an upload of a record it already
    accepted as that record again, never as a refusal.

    ``records_not_checked`` lists the records the server received and could not check. Such a record is neither accepted
    nor refused: no entry names the digest of a record a stage accepted or of an upload that conflicted, nor a digest
    that ``refused_records`` or ``refused_uploads`` names at the same unit and stage, and no stage counts as accepted
    through it, so a stage whose only record was not checked is in ``stages_never_accepted`` and its documents are not
    in ``documents_never_accepted``. A record later accepted or found conflicting (the same digest) leaves
    ``records_not_checked``, and so does one later refused at the same unit and stage (in a run whose upload tokens name
    no unit, an entry that names no unit is at every unit of its stage). A different record accepted at the same stage
    leaves the entry listed, as it does for a refused record; so do the same bytes refused at another unit or stage.

    ``refused_records``, ``refused_uploads`` and ``records_not_checked`` together list at most as many entries as
    a run's units, stages and uploads per stage allow, since each is an upload the server took within its budget: a
    server's upload budget for one run, the most uploads it takes before it refuses the rest, must allow no more.
    ``upload_budget_exceeded`` names the upload that exceeded that budget; when it is
    null, the two lists of refusals name every record and upload the server refused.
    No refusal names the budget as its reason.
    """

    unanswered_results: Annotated[
        list[UnansweredResult], Field(max_length=MAX_UNITS * len(RUN_STAGES) * MAX_BUNDLE_ASSERTIONS)
    ]
    """The required assertions that the record that counts at a stage holds no evaluation of, at stages that accepted
    a record; sorted by unit, then stage in lifecycle order, then assertion id, each once."""
    stages_never_accepted: Annotated[list[StageNeverAccepted], Field(max_length=MAX_UNITS * len(RUN_STAGES))]
    """Each expected stage of each unit that accepted no record, and only those; for a run that holds no unit, each
    expected stage once with no unit. Sorted by unit, then stage in lifecycle order, each once."""
    documents_never_accepted: Annotated[list[DocumentNeverAccepted], Field(max_length=MAX_UNITS * MAX_EVIDENCE_REFS)]
    """The documents other than the record that a stage which accepted a record was to send, and that the server never
    accepted; sorted by unit, then stage in lifecycle order, then document and evidence register entry, each once."""
    refused_records: Annotated[list[RefusedRecord], Field(max_length=MAX_UPLOADS_REFUSED_OR_NOT_CHECKED)]
    """The records the server read and refused, sorted by unit (an entry with no unit first), then stage in lifecycle
    order, then digest, each once; incomplete when an upload exceeded the run's upload budget."""
    refused_uploads: Annotated[list[RefusedUpload], Field(max_length=MAX_UPLOADS_REFUSED_OR_NOT_CHECKED)]
    """The uploads the server refused before reading them as records, sorted by unit (an entry with no unit first),
    then stage in lifecycle order, then digest, each once; incomplete when an upload exceeded the run's upload
    budget."""
    records_not_checked: Annotated[list[RecordNotChecked], Field(max_length=MAX_UPLOADS_REFUSED_OR_NOT_CHECKED)]
    """The records the server received and could not check, so it neither accepted nor refused them; sorted by unit
    (an entry with no unit first), then stage in lifecycle order, then digest, each once."""
    upload_budget_exceeded: UploadBudgetExceeded | None
    """The upload that went over the run's upload budget, after which the server refused every upload of the run
    without listing it; null when none did."""

    @model_validator(mode="after")
    def _refused_and_not_checked_within_the_upload_budget(self) -> Gaps:
        listed = len(self.refused_records) + len(self.refused_uploads) + len(self.records_not_checked)
        if listed > MAX_UPLOADS_REFUSED_OR_NOT_CHECKED:
            raise ValueError(
                f"a run statement lists at most {MAX_UPLOADS_REFUSED_OR_NOT_CHECKED} refused records, refused "
                "uploads and records not checked together"
            )
        if any(refused.reason == UPLOAD_BUDGET_EXCEEDED for refused in self.refusals):
            raise ValueError(
                "no refused record or refused upload names the reason upload_budget_exceeded: the run statement names "
                "the upload that exceeded the run's upload budget in upload_budget_exceeded"
            )
        return self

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
            "records_not_checked": [(*_stage_key(g.unit, g.stage), g.digest) for g in self.records_not_checked],
        }
        for name, keys in lists.items():
            if not _sorted_once(keys):
                raise ValueError(
                    f"{name} names each entry once, sorted by unit, then stage in the order of the lifecycle, then "
                    "assertion id, document and its evidence register entry, or digest"
                )
        return self

    @model_validator(mode="after")
    def _not_checked_is_not_refused(self) -> Gaps:
        refused = {(refusal.unit, refusal.stage, refusal.digest) for refusal in self.refusals}
        if refused & {(entry.unit, entry.stage, entry.digest) for entry in self.records_not_checked}:
            raise ValueError(NOT_CHECKED_IS_NOT_REFUSED)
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
    every gap names an expected stage and a unit of ``units`` (a refusal, a record not checked or the upload that
    exceeded the run's upload budget may name no unit), the stages never accepted are exactly the expected stages of
    each unit that are not in ``accepting``, the stages that accepted a record (each expected stage once with no unit
    when ``units`` is empty), unanswered results and documents never accepted are of those stages, each such document
    is one of ``required``, the stage's required documents other than the record, or of ``named``, the documents the
    record may name beside them, by stage, naming its evidence register entry exactly when it is a named one, and
    nothing of ``accepted_or_conflicting``, the digests accepted or conflicting, is also refused or not checked."""
    exceeded = [] if gaps.upload_budget_exceeded is None else [gaps.upload_budget_exceeded]
    gap_stages: list[tuple[str | None, str]] = [
        (gap.unit, gap.stage)
        for gap in [
            *gaps.unanswered_results,
            *gaps.stages_never_accepted,
            *gaps.documents_never_accepted,
            *gaps.refusals,
            *gaps.records_not_checked,
            *exceeded,
        ]
    ]
    # An entry with no unit skips the unit check: its token named no unit, and the run's units do not hold its own.
    if any((unit is not None and unit not in units) or stage not in expected for unit, stage in gap_stages):
        raise ValueError("a run statement's gaps name units of the run and stages it expects only")
    # A run that holds no unit accepted no record: it names each expected stage once, with no unit.
    held: set[tuple[str | None, str]] = {(unit, stage) for unit in units for stage in expected}
    never = held - set(accepting) if units else {(None, stage) for stage in expected}
    if {(gap.unit, gap.stage) for gap in gaps.stages_never_accepted} != never:
        raise ValueError(
            "stages_never_accepted names exactly the expected stages of each unit that accepted no record, and for a "
            "run that holds no unit each expected stage once with no unit"
        )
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
    if set(accepted_or_conflicting) & {entry.digest for entry in gaps.records_not_checked}:
        raise ValueError("a record the server could not check is never a record it accepted or one that conflicted")


def check_not_checked_is_not_refused_without_units(gaps: Gaps) -> None:
    """Raise ``ValueError`` when ``gaps``, of a run whose upload tokens name no unit, list the same bytes as not checked
    and as refused at one stage, where either entry names no unit: such an entry is at every unit of its stage."""
    units_refused: dict[tuple[str, str], set[str | None]] = {}
    for refusal in gaps.refusals:
        units_refused.setdefault((refusal.digest, refusal.stage), set()).add(refusal.unit)
    for entry in gaps.records_not_checked:
        units = units_refused.get((entry.digest, entry.stage), set())
        if (entry.unit is None and units) or None in units:
            raise ValueError(NOT_CHECKED_IS_NOT_REFUSED)


def check_scanner_results_refusals(activity: ActivityName, gaps: Gaps) -> None:
    """Raise ``ValueError`` unless ``gaps`` list a record as refused for a reason of ``SCANNER_RESULTS_REFUSALS`` only
    for an activity, at a stage and for a reason of ``SCANNER_RESULTS_REFUSAL_PLACES``, and list no upload as refused
    for one: the server never reads a refused upload as a record."""
    if any(refused.reason in SCANNER_RESULTS_REFUSALS for refused in gaps.refused_uploads):
        raise ValueError("an upload the server refused before reading it is never refused for its scanner results")
    place = SCANNER_RESULTS_REFUSAL_PLACES.get(activity)
    for refused in gaps.refused_records:
        if refused.reason not in SCANNER_RESULTS_REFUSALS:
            continue
        if place is None:
            raise ValueError(
                f"a record of an {activity} run is never refused for its scanner results: the server checks no kept "
                "scanner files of its records"
            )
        stage, reasons = place
        if refused.stage != stage:
            raise ValueError(
                f"a record of an {activity} run is refused for its scanner results at the {stage} stage only: the "
                "server checks the kept files of that stage"
            )
        if refused.reason not in reasons:
            raise ValueError(f"a record of an {activity} run is never refused for the reason {refused.reason}")
