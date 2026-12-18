"""How a run statement lists a record, and what the comparison notes about it besides its differences."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import NamedTuple, TypeVar

from iltero_schemas.change_types import ACTIVITIES
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.fields import RUN_STAGES
from iltero_schemas.models.common.run_statement import RecordListing, RunStatement, UnitStatement
from iltero_schemas.models.common.run_statement_gaps import RecordNotChecked, RefusedRecord, RefusedUpload
from iltero_schemas.statement.deploy_acceptance_differences import external_image_notes
from iltero_schemas.statement.reasons import (
    RECORD_ALSO_LISTED_ELSEWHERE,
    RECORD_EXCEEDED_THE_UPLOAD_BUDGET,
    RECORD_IS_A_CONFLICTING_UPLOAD,
    RECORD_MAY_HAVE_BEEN_REFUSED_FOR_THE_UPLOAD_BUDGET,
    RECORD_NOT_CHECKED_BY_THE_SERVER,
    RECORD_NOT_LISTED,
    RECORD_NOT_THE_ONE_THAT_COUNTS,
    RECORD_REFUSED_BY_THE_SERVER,
)

__all__ = [
    "GapEntry",
    "LISTING_DIFFERENCES",
    "Place",
    "gap_listing",
    "is_at",
    "listing_difference",
    "listing_of",
    "notes_of",
    "own_place",
    "refusal_listing",
]

_Entry = TypeVar("_Entry", RefusedRecord | RefusedUpload, RecordNotChecked)

GapEntry = RefusedRecord | RefusedUpload | RecordNotChecked


class Place(NamedTuple):
    """Where a run statement lists a record's upload: the unit (None when it names none), the stage (None for a record
    with no stage), and whether the run's upload tokens name no unit, so that an entry naming none is at every unit of
    its stage."""

    unit: str | None
    stage: str | None
    tokens_name_no_unit: bool


def own_place(car: CAR, statement: RunStatement) -> Place:
    """The place a record is sent to, as the statement names it: the record's unit when the
    statement's units hold it and None otherwise, and the latest of its stages in the order of the lifecycle. This is
    read from the record, not from the token it came with: a record sent under another unit's or stage's token has no
    entry at this place."""
    held = any(unit.unit == car.unit for unit in statement.predicate.units)
    stages = [stage.value for stage in car.stages]
    return Place(
        car.unit if held else None,
        max(stages, key=RUN_STAGES.index) if stages else None,
        not ACTIVITIES[statement.predicate.run.activity].upload_tokens_name_a_unit,
    )


def is_at(place: Place, entry: GapEntry) -> bool:
    """Whether ``entry`` is at ``place``: at its stage, and at its unit, or at none in a run whose upload tokens name no
    unit."""
    return entry.stage == place.stage and (
        entry.unit == place.unit or (place.tokens_name_no_unit and entry.unit is None)
    )


def _first(place: Place, record_digest: str, entries: Sequence[_Entry]) -> _Entry | None:
    """The entry of ``entries`` that names the record, the one at ``place`` first; None when none names it."""
    named = [entry for entry in entries if entry.digest == record_digest]
    return next((entry for entry in named if is_at(place, entry)), named[0] if named else None)


def gap_listing(car: CAR, record_digest: str, statement: RunStatement) -> tuple[RecordListing, GapEntry] | None:
    """``refused`` or ``not_checked`` with the entry that lists the record so, when the statement's gaps list it either
    way; None otherwise. The entry at the record's own place decides (``own_place``), so the same bytes refused under
    another token do not hide that the server never checked them where they were sent. When neither is at that place,
    a refusal comes before a record not checked."""
    gaps = statement.predicate.gaps
    place = own_place(car, statement)
    refused = _first(place, record_digest, gaps.refusals)
    not_checked = _first(place, record_digest, gaps.records_not_checked)
    if refused is not None and is_at(place, refused):
        return "refused", refused
    if not_checked is not None and is_at(place, not_checked):
        return "not_checked", not_checked
    if refused is not None:
        return "refused", refused
    if not_checked is not None:
        return "not_checked", not_checked
    return None


def refusal_listing(car: CAR, record_digest: str, statement: RunStatement) -> RefusedRecord | RefusedUpload | None:
    """The refusal that lists the record as refused (``gap_listing``); None when the statement does not."""
    listed = gap_listing(car, record_digest, statement)
    if listed is None or isinstance(listed[1], RecordNotChecked):
        return None
    return listed[1]


def listing_of(
    car: CAR, record_digest: str, unit: UnitStatement | None, statement: RunStatement
) -> tuple[RecordListing, str | None]:
    """How the statement lists the record, and the record that replaced it."""
    listed = gap_listing(car, record_digest, statement)
    if listed is not None:
        return listed[0], None
    if any(subject.name == car.unit and subject.record_digest == record_digest for subject in statement.subject):
        return "subject", None
    stages = unit.stages if unit is not None else []
    for stage in stages:
        for accepted in stage.accepted_records:
            if accepted.digest == record_digest:
                if accepted.counts:
                    return "counting_record", unit.final_record if unit is not None else None
                return "earlier_copy", stage.counting_record
    if any(record_digest in stage.conflicting_uploads for stage in stages):
        return "conflicting_upload", None
    return "not_listed", None


LISTING_DIFFERENCES: Mapping[RecordListing, tuple[str, str]] = {
    "refused": (RECORD_REFUSED_BY_THE_SERVER, "the run statement lists this record as refused"),
    "conflicting_upload": (
        RECORD_IS_A_CONFLICTING_UPLOAD,
        "the run statement lists this record as an upload that conflicted with the record that counts",
    ),
    "not_listed": (RECORD_NOT_LISTED, "the run statement does not list this record"),
}


_NOT_CHECKED_WHY = {
    "check_did_not_finish": "its check did not finish",
    "run_ended_before_check": "the run ended before it was checked",
}


def listing_difference(
    car: CAR, listed_as: RecordListing, record_digest: str, statement: RunStatement
) -> tuple[str, str] | None:
    """The difference a listing other than an accepted one gives: its reason code and sentence, or None for an accepted
    listing. A record listed as not checked says why, in the reason of the entry that lists it so (``gap_listing``)."""
    listed = gap_listing(car, record_digest, statement)
    if listed is not None and isinstance(entry := listed[1], RecordNotChecked):
        sentence = f"the run statement lists this record as received but not checked: {_NOT_CHECKED_WHY[entry.reason]}"
        return RECORD_NOT_CHECKED_BY_THE_SERVER, sentence
    return LISTING_DIFFERENCES.get(listed_as)


def _listed_elsewhere(car: CAR, record_digest: str, statement: RunStatement) -> list[tuple[str, str]]:
    """A note for each other entry of the statement's gaps that names the record's digest, beside the one that lists it
    (``gap_listing``)."""
    listed = gap_listing(car, record_digest, statement)
    gaps = statement.predicate.gaps
    others: list[GapEntry] = [
        entry
        for entry in [*gaps.refusals, *gaps.records_not_checked]
        if entry.digest == record_digest and (listed is None or entry is not listed[1])
    ]
    notes = []
    for entry in others:
        where = f"at the {entry.stage} stage" + ("" if entry.unit is None else f" of the unit {entry.unit}")
        if isinstance(entry, RecordNotChecked):
            sentence = (
                f"the run statement also lists these bytes as not checked {where}: {_NOT_CHECKED_WHY[entry.reason]}"
            )
        else:
            sentence = f"the run statement also lists these bytes as refused {where}, for {entry.reason}"
        notes.append((RECORD_ALSO_LISTED_ELSEWHERE, sentence))
    return notes


def notes_of(
    car: CAR, unit: UnitStatement | None, listed_as: RecordListing, record_digest: str, statement: RunStatement
) -> list[tuple[str, str]]:
    """What the comparison says that is not a difference: an accepted record a later one replaced, the same bytes
    listed as refused or not checked beside the entry that lists the record, the record whose upload exceeded the run's
    upload budget, a record not listed of a run that exceeded it, or an image accepted by its digest."""
    gaps = statement.predicate.gaps
    notes: list[tuple[str, str]] = []
    if listed_as == "earlier_copy":
        replaced = "a later record replaced this one at its stage"
        notes.append((RECORD_NOT_THE_ONE_THAT_COUNTS, replaced))
    notes += _listed_elsewhere(car, record_digest, statement)
    exceeded = gaps.upload_budget_exceeded
    if exceeded is not None and exceeded.received_digest == record_digest:
        exceeding = "this record's upload is the one that exceeded the run's upload budget"
        notes.append((RECORD_EXCEEDED_THE_UPLOAD_BUDGET, exceeding))
    elif exceeded is not None and listed_as == "not_listed":
        notes.append(
            (
                RECORD_MAY_HAVE_BEEN_REFUSED_FOR_THE_UPLOAD_BUDGET,
                "the run exceeded its upload budget and the server refused every later upload without listing it, so "
                "this record may have been refused for the budget",
            )
        )
    return notes + list(external_image_notes(car, unit))
