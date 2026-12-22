"""What a verification report says about the other records of the record's unit and run.

A run's records are written at different times, and a later record holds the stages before it. A verifier given
several records of one unit of one run checks that each stage, and each part of the change a stage is the first to
state, reads the same in every record that holds it, and lists each place where one does not.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated

from pydantic import AfterValidator, Field

from iltero_schemas.models.common.base import StageValue, StrictModel
from iltero_schemas.models.common.fields import MAX_PATH_LENGTH, Digest, plain_text
from iltero_schemas.models.common.report_trust import Sentence

__all__ = [
    "ComparedRecord",
    "MAX_UNIT_RECORDS",
    "UnitRecordDisagreement",
    "UnitRecordsFinding",
    "UnitRecordsProblem",
]

# The most other records of one unit and run a verifier compares with the record under verification: 16, so 17 are
# compared. A unit has four stages, each written once, with room for twelve more records written again. A record has
# at most one disagreement for each of its stages (four), each part of the change a stage owns (at most eight), each
# of the two ways an evidence entry can be wrong and each of the eight fixed parts: twenty-two, under the bound below.
MAX_UNIT_RECORDS = 16
_MAX_DISAGREEMENTS_PER_RECORD = 32


class UnitRecordsProblem(StrEnum):
    """How a record of a unit disagrees with the reference record of a stage."""

    carried_stage_differs = "carried_stage_differs"
    change_part_differs = "change_part_differs"
    evidence_entry_missing = "evidence_entry_missing"
    evidence_entry_differs = "evidence_entry_differs"
    fixed_part_differs = "fixed_part_differs"


class ComparedRecord(StrictModel):
    """One record the verifier compared."""

    digest: Digest
    """The record's digest, the one a verification report names its record by."""
    under_verification: bool
    """True for the record this report is about, false for a record the verifier was given beside it."""
    listed_by_the_run_statement: bool
    """True when a run statement that verified lists this record as one the server accepted (by the digest of the
    record it was packaged from, for a packaged record); false when it does not, and for every record when no
    statement verified."""


class UnitRecordDisagreement(StrictModel):
    """One place where a record of the unit says otherwise than the reference record of the same stage."""

    reason: Annotated[UnitRecordsProblem, Field(strict=False)]
    """``carried_stage_differs``, the record holds the stage differently from the reference record of that stage;
    ``change_part_differs``, it states a part of the change differently from the reference record of the stage owning
    the part; ``evidence_entry_missing``, it lacks an entry of the evidence register that the reference record keeps;
    ``evidence_entry_differs``, it keeps that entry with other content; ``fixed_part_differs``, it holds a part that
    never changes between the records of a unit differently from the reference record of its first stage."""
    stage: StageValue
    """The stage that is held differently, the stage that owns the part of the change that is stated differently, the
    first stage the reference record counts at for an evidence entry, or the first stage of the record for a fixed
    part."""
    part: Annotated[str, Field(min_length=1, max_length=MAX_PATH_LENGTH), AfterValidator(plain_text)] | None
    """The part of the change that is stated differently, the path of the evidence entry that is missing or differs, or
    the name of the fixed part that differs; null when a whole stage is held differently."""
    record: Digest
    """The digest of the record that says otherwise."""
    reference: Digest
    """The digest of the reference record of the stage, the one it is compared with."""
    affected: Annotated[int, Field(ge=1)]
    """How many entries of the evidence register the disagreement covers, counted against the one reference record named
    here only (another reference of the same record may add more): the first one is named in ``part``. One for every
    other reason."""
    reference_counts: bool
    """True when the run statement lists the reference record as the one that counts at the stage. False when the
    reference is only the first of the compared records that holds the stage, in the order their digests give among
    those that hold as many stages, which does not show that it counts. Also False when ``record`` is the counted
    record, held to keep the entries of an earlier record: the reference named there is the earlier record, which is
    not the counted one."""
    sentence: Sentence
    """The disagreement in a plain sentence, naming both records."""


class UnitRecordsFinding(StrictModel):
    """What comparing the records of the unit and run of the record gave. It is null in the report when the verifier
    was given no other record of that unit and run."""

    compared: Annotated[list[ComparedRecord], Field(min_length=2, max_length=MAX_UNIT_RECORDS + 1)]
    """The compared records by digest, the ones with fewer stages first and the rest in the order of their digests;
    exactly one is the record under verification."""
    disagreements: Annotated[
        list[UnitRecordDisagreement], Field(max_length=(MAX_UNIT_RECORDS + 1) * _MAX_DISAGREEMENTS_PER_RECORD)
    ]
    """Each place where the records disagree, in the order of the compared records; empty when they agree."""

    def fails_the_record(self, statement_verified: bool) -> bool:
        """Whether a disagreement fails the record under verification. With a run statement that verified
        (``statement_verified``), only a disagreement between that record and another record the statement lists
        counts: the record under verification is one side of it, the record or the reference. With no statement that
        verified, any disagreement the record is one side of counts. Every other disagreement stays a finding."""
        mine = next(each.digest for each in self.compared if each.under_verification)
        listed = {each.digest for each in self.compared if each.listed_by_the_run_statement}
        for each in self.disagreements:
            if mine not in (each.record, each.reference):
                continue
            other = each.reference if each.record == mine else each.record
            if not statement_verified or other in listed:
                return True
        return False
