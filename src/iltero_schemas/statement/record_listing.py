"""How a run statement lists a record, and what the comparison notes about it besides its differences."""

from __future__ import annotations

from collections.abc import Mapping

from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.run_statement import RecordListing, RunStatement, UnitStatement
from iltero_schemas.models.common.run_statement_gaps import Gaps
from iltero_schemas.statement.deploy_acceptance_differences import external_image_notes
from iltero_schemas.statement.reasons import (
    RECORD_EXCEEDED_THE_UPLOAD_BUDGET,
    RECORD_IS_A_CONFLICTING_UPLOAD,
    RECORD_MAY_HAVE_BEEN_REFUSED_FOR_THE_UPLOAD_BUDGET,
    RECORD_NOT_LISTED,
    RECORD_NOT_THE_ONE_THAT_COUNTS,
    RECORD_REFUSED_BY_THE_SERVER,
)


def listing_of(
    car: CAR, record_digest: str, unit: UnitStatement | None, statement: RunStatement
) -> tuple[RecordListing, str | None]:
    """How the statement lists the record, and the record that replaced it."""
    gaps = statement.predicate.gaps
    if record_digest in {refused.digest for refused in gaps.refusals}:
        return "refused", None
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


def notes_of(
    car: CAR, unit: UnitStatement | None, listed_as: RecordListing, record_digest: str, gaps: Gaps
) -> list[tuple[str, str]]:
    """What the comparison says that is not a difference: an accepted record a later one replaced, the record whose
    upload exceeded the run's upload budget, a record not listed of a run that exceeded it, or an image accepted by its
    digest."""
    notes: list[tuple[str, str]] = []
    if listed_as == "earlier_copy":
        replaced = "a later record replaced this one at its stage"
        notes.append((RECORD_NOT_THE_ONE_THAT_COUNTS, replaced))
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
