"""What a verification report says about the other records of the record's unit and run.

A run's records are written at different times, and a later record holds the stages before it. A verifier given
several records of one unit of one run checks that each stage, and each part of the change a stage is the first to
state, reads the same in every record that holds it, and lists each place where one does not. A verifier that is
required to compare every record the run statement lists as accepted for the unit also says which of them it was not
given, for which of them the file it was given is not that record, and which it left unread because it compares at most
``MAX_UNIT_RECORDS`` other records.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated

from pydantic import AfterValidator, Field, model_validator

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.base import StageValue, StrictModel
from iltero_schemas.models.common.fields import MAX_PATH_LENGTH, Digest, plain_text
from iltero_schemas.models.common.report_trust import Sentence
from iltero_schemas.models.common.run_statement_gaps import MAX_UPLOADS_PER_STAGE

__all__ = [
    "ComparedRecord",
    "MAX_UNIT_RECORDS",
    "UnitRecordDisagreement",
    "UnitRecordRef",
    "UnitRecordsFinding",
    "UnitRecordsProblem",
]

# The most other records of one unit and run a verifier compares with the record under verification: 64, so 65 are
# compared. 64 is about one stage's uploads, the most a stage accepts, which re-runs and replaced attempts can fill. A
# record has at most one disagreement for each of its stages (four), each part of the change a stage owns (at most
# eight), each of the two ways an evidence entry can be wrong and each of the eight fixed parts: twenty-two, under the
# bound below.
MAX_UNIT_RECORDS = 64
_MAX_DISAGREEMENTS_PER_RECORD = 32
# The most records a run statement lists as accepted for one unit: each of its stages accepts at most this many.
_MAX_ACCEPTED_RECORDS = len(Stage) * MAX_UPLOADS_PER_STAGE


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
    """True when a run statement that verified lists this record as one the server accepted at a stage of its unit
    (by the digest of the record it was packaged from, for a packaged record), whether it counts there or a later
    attempt of the pipeline replaced it; false when it does not, and for every record when no statement verified."""
    counts_at_a_stage: bool
    """True when a run statement that verified lists this record as the one that counts at a stage of its unit; false
    for a record it lists only as accepted and later replaced, for one it does not list, and for every record when no
    statement verified. A record that counts is always listed."""

    @model_validator(mode="after")
    def _counts_only_when_listed(self) -> ComparedRecord:
        if self.counts_at_a_stage and not self.listed_by_the_run_statement:
            raise ValueError("a compared record counts at a stage only when the run statement lists it")
        return self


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


class UnitRecordRef(StrictModel):
    """A record the run statement lists as accepted for the unit, by the first stage that lists it and its digest."""

    stage: StageValue
    """The first stage, in the order of the lifecycle, at which the run statement lists the record as accepted."""
    digest: Digest
    """The record's digest, the one the run statement lists it by."""


def _in_order(records: list[UnitRecordRef]) -> bool:
    keys = [(list(Stage).index(each.stage), each.digest) for each in records]
    return all(earlier < later for earlier, later in zip(keys, keys[1:], strict=False))


class UnitRecordsFinding(StrictModel):
    """What comparing the records of the unit and run of the record gave. It is null in the report when the verifier
    was given no other record of that unit and run and was not required to compare every accepted record."""

    compared: Annotated[list[ComparedRecord], Field(min_length=1, max_length=MAX_UNIT_RECORDS + 1)]
    """The compared records by digest, the ones with fewer stages first and the rest in the order of their digests;
    exactly one is the record under verification. It is the only one when the verifier was given no other record of the
    unit and run."""
    disagreements: Annotated[
        list[UnitRecordDisagreement], Field(max_length=(MAX_UNIT_RECORDS + 1) * _MAX_DISAGREEMENTS_PER_RECORD)
    ]
    """Each place where the records disagree, in the order of the compared records; empty when they agree."""
    accepted_records_not_given: Annotated[list[UnitRecordRef], Field(max_length=_MAX_ACCEPTED_RECORDS)] | None
    """The records the run statement lists as accepted for the unit, counting or replaced, other than the record under
    verification, that the verifier was not given: by stage in the order of the lifecycle, then by digest. An empty list
    means the verifier was required to compare every accepted record and was given every one. It is null when the
    verifier was not required to, or when no run statement verified, so the records accepted are not known; then the
    comparison may be incomplete, and null never says that nothing is missing."""
    accepted_records_with_a_wrong_file: Annotated[list[UnitRecordRef], Field(max_length=_MAX_ACCEPTED_RECORDS)] | None
    """The records the run statement lists as accepted for the unit for which the verifier was given a file that is not
    that record, in the same order. Such a record was not compared. It is null exactly when
    ``accepted_records_not_given`` is."""
    accepted_records_not_read: Annotated[list[UnitRecordRef], Field(max_length=_MAX_ACCEPTED_RECORDS)] | None
    """The records the run statement lists as accepted for the unit that the verifier left unread, though they may have
    been given, because it compares at most ``MAX_UNIT_RECORDS`` other records of a unit and run: the records that
    count at a stage are read first. In the same order. Such a record was not compared. It is null exactly when
    ``accepted_records_not_given`` is."""

    @model_validator(mode="after")
    def _accepted_records_are_known_together(self) -> UnitRecordsFinding:
        lists = (
            self.accepted_records_not_given,
            self.accepted_records_with_a_wrong_file,
            self.accepted_records_not_read,
        )
        if len(self.compared) == 1 and all(each is None for each in lists):
            raise ValueError(
                "a record compared with no other record is reported only when the records accepted are known"
            )
        if any(each is None for each in lists):
            if not all(each is None for each in lists):
                raise ValueError(
                    "the records not given, the records with a wrong file and the records not read are known together "
                    "or not at all"
                )
            return self
        known = [each for each in lists if each is not None]
        if not all(_in_order(each) for each in known):
            raise ValueError(
                "records accepted for a unit are listed by stage in the order of the lifecycle, then digest"
            )
        named = [each.digest for each in (*known[0], *known[1], *known[2])]
        if len(set(named)) != len(named) or set(named) & {each.digest for each in self.compared}:
            raise ValueError(
                "a record accepted for a unit is compared, not given, given wrongly or not read, never two of them"
            )
        return self

    @property
    def some_accepted_record_is_not_given(self) -> bool:
        """Whether the run statement lists an accepted record of the unit that the verifier was not given."""
        return bool(self.accepted_records_not_given)

    @property
    def some_given_file_is_wrong(self) -> bool:
        """Whether the verifier was given, for an accepted record of the unit, a file that is not that record."""
        return bool(self.accepted_records_with_a_wrong_file)

    @property
    def some_accepted_record_is_not_compared(self) -> bool:
        """Whether an accepted record of the unit was not compared for want of a file: not given, or not read."""
        return bool(self.accepted_records_not_given or self.accepted_records_not_read)

    def fails_the_record(self, statement_verified: bool) -> bool:
        """Whether a disagreement fails the record under verification, which is one side of it, the record or the
        reference. With a run statement that verified (``statement_verified``), a disagreement between two records
        that each count at a stage of the unit fails it, and so does a fixed part that differs between two records the
        statement lists: a record the statement accepted and a later attempt replaced may hold its stages, its change
        and its evidence otherwise, never a part that does not change between the records of a unit. With no statement
        that verified, any disagreement the record is one side of fails it. Every other disagreement stays a
        finding."""
        mine = next(each.digest for each in self.compared if each.under_verification)
        counting = {each.digest for each in self.compared if each.counts_at_a_stage}
        listed = {each.digest for each in self.compared if each.listed_by_the_run_statement}
        for each in self.disagreements:
            if mine not in (each.record, each.reference):
                continue
            both = {mine, each.reference if each.record == mine else each.record}
            fixed = each.reason is UnitRecordsProblem.fixed_part_differs
            if not statement_verified or both <= counting or (fixed and both <= listed):
                return True
        return False
