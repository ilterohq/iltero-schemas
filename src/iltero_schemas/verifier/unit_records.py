"""What the records of one unit of one run must agree on.

A run's records are written at different times: the record of a later stage holds the stages before it. Each stage, and
each part of the change a stage is the first to state, belongs to one stage (its owner) and is the same in every record
that holds that stage. The evidence register of each reference record must reappear in every later record, entry by
entry matched by path; a later record may add entries. The parts a record never changes (``FIXED_PARTS``) read the
same as in the record that counts at its first stage. ``unit_records_problems`` lists where the records it is given say
otherwise.

Each stage has one reference record that the others holding the stage are compared with: the record the run statement
lists as the one that counts at that stage, when it is among the records. Otherwise it is the first of the records that
holds the stage, which is not known to count, and the finding says so.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

from iltero_schemas.canonical.common.encoding import digest_of
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.change_type import IAC_CHANGE_ACTIVITY, IMAGE_DEPLOY_ACTIVITY
from iltero_schemas.models.common.json_of import json_of
from iltero_schemas.models.common.report_unit_records import (
    MAX_UNIT_RECORDS,
    ComparedRecord,
    UnitRecordDisagreement,
    UnitRecordsFinding,
    UnitRecordsProblem,
)
from iltero_schemas.statement.packaged import unpackaged_record, unpackaged_record_digest

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.run_statement import RunClosePredicate

__all__ = [
    "CHANGE_PARTS_BY_OWNER_STAGE",
    "FIXED_PARTS",
    "UnitRecordsDisagreement",
    "UnitRecordsProblem",
    "record_digest_of",
    "unit_records_finding",
    "unit_records_problems",
]

# The top-level parts of a record that never change between the records of one unit and run, so each reads the same, as
# a whole, as in the record that counts at the record's first stage. Parts a later stage derives from the stages
# (the events, the coverage, the verdict, the evidence status and whether all expected stages reported) are not here.
FIXED_PARTS: Final = (
    "metadata",
    "run",
    "unit",
    "subject",
    "units_file",
    "redaction_policy",
    "expected_stages",
    "out_of_scope",
)
# The parts of each activity's change, by the stage that owns them: the first stage at which the change states them.
CHANGE_PARTS_BY_OWNER_STAGE: Final[Mapping[str, Mapping[Stage, tuple[str, ...]]]] = {
    IAC_CHANGE_ACTIVITY: {
        Stage.PLAN: ("activity", "digest", "plan"),
        Stage.PRE_DEPLOY: ("replan_check",),
        Stage.POST_DEPLOY: ("deployment", "identity"),
        Stage.POST_VERIFY: ("drift_check",),
    },
    IMAGE_DEPLOY_ACTIVITY: {
        Stage.PRE_DEPLOY: (
            "accepted_external_image",
            "activity",
            "build",
            "digest",
            "image",
            "vulnerability_scan_settings",
        ),
        Stage.POST_DEPLOY: ("deployment",),
        Stage.POST_VERIFY: ("drift_check",),
    },
}


_EVIDENCE_PROBLEMS: Final = (UnitRecordsProblem.evidence_entry_missing, UnitRecordsProblem.evidence_entry_differs)


@dataclass(frozen=True)
class UnitRecordsDisagreement:
    """Where the records disagree and how: the record at position ``number`` of the records given says otherwise than
    the one at position ``reference_number``, about ``stage`` or, when ``part`` is given, about that part of the change
    the stage owns, the fixed part it names, or (for an evidence problem) the first path of ``affected`` entries.
    ``reference_counts`` says the run statement lists the reference record as the one that counts."""

    number: int
    reference_number: int
    stage: Stage
    part: str | None
    problem: UnitRecordsProblem
    reference_counts: bool
    affected: int = 1

    @property
    def where(self) -> str:
        """``records.<number>.stages.<stage>``, ``records.<number>.change.<part>``,
        ``records.<number>.evidence_refs.<path>`` or ``records.<number>.<fixed part>``."""
        if self.problem is UnitRecordsProblem.fixed_part_differs:
            return f"records.{self.number}.{self.part}"
        if self.problem in _EVIDENCE_PROBLEMS:
            return f"records.{self.number}.evidence_refs.{self.part}"
        tail = f"stages.{self.stage.value}" if self.part is None else f"change.{self.part}"
        return f"records.{self.number}.{tail}"


def record_digest_of(car: CAR) -> str:
    """The digest of ``car``, the one a verification report names its record by."""
    return digest_of(json_of(car))


def _references(cars: Sequence[CAR], counting: Mapping[Stage, str], listed: Sequence[str]) -> dict[Stage, int]:
    """The position of the reference record of each stage the ``cars`` hold: the one the run statement lists as
    counting, else the first that holds the stage."""
    references: dict[Stage, int] = {}
    for number, car in enumerate(cars):
        for stage in car.stages:
            references.setdefault(stage, number)
            if counting.get(stage) == listed[number]:
                references[stage] = number
    return references


def _evidence_entries_lacking(holder: CAR, source: CAR) -> list[tuple[str, UnitRecordsProblem]]:
    """The entries of ``source``'s evidence register that ``holder`` lacks or keeps with other content, matched by
    ``path``, never by position, in the order of ``source``'s register."""
    kept = {entry.path: json_of(entry) for entry in holder.evidence_refs}
    found: list[tuple[str, UnitRecordsProblem]] = []
    for entry in source.evidence_refs:
        if entry.path not in kept:
            found.append((entry.path, UnitRecordsProblem.evidence_entry_missing))
        elif kept[entry.path] != json_of(entry):
            found.append((entry.path, UnitRecordsProblem.evidence_entry_differs))
    return found


def _evidence_problems(
    cars: Sequence[CAR], references: Mapping[Stage, int], counting: Mapping[Stage, str], listed: Sequence[str]
) -> list[UnitRecordsDisagreement]:
    """Where the evidence register of a record does not hold the entries it must. For each reference record, every
    other record that holds a stage it is the reference of is held to it: a record written after the reference keeps
    every entry of the reference, and, when the reference is the one the run statement lists as counting, the
    reference keeps every entry of a record written before it. A later record may add entries. Each record is listed
    at most once for each reason, with the number of entries affected and the first path."""
    problems: dict[tuple[int, UnitRecordsProblem], UnitRecordsDisagreement] = {}
    for reference_number in sorted(set(references.values())):
        stages = [each for each, number in references.items() if number == reference_number]
        stage = min(stages, key=_stage_position)
        counts = counting.get(stage) == listed[reference_number]
        others = {
            number for number, car in enumerate(cars) if number != reference_number and set(car.stages) & set(stages)
        }
        for number in sorted(others):
            if number > reference_number:
                holder, source = number, reference_number
            elif counts:
                holder, source = reference_number, number
            else:
                continue
            # The reference record is the one listed as counting, so when it is the holder, the record it is held to
            # is not.
            reference_counts = counts and holder != reference_number
            lacking = _evidence_entries_lacking(cars[holder], cars[source])
            for reason in (UnitRecordsProblem.evidence_entry_missing, UnitRecordsProblem.evidence_entry_differs):
                paths = [path for path, kind in lacking if kind is reason]
                if paths and (holder, reason) not in problems:
                    problems[(holder, reason)] = UnitRecordsDisagreement(
                        holder, source, stage, paths[0], reason, reference_counts, len(paths)
                    )
    return list(problems.values())


def _fixed_part_problems(
    cars: Sequence[CAR], references: Mapping[Stage, int], counting: Mapping[Stage, str], listed: Sequence[str]
) -> list[UnitRecordsDisagreement]:
    """Every fixed part (``FIXED_PARTS``) that a record holds differently from the record that counts at its first
    stage."""
    problems: list[UnitRecordsDisagreement] = []
    for number, car in enumerate(cars):
        first = min(car.stages, key=_stage_position)
        reference_number = references[first]
        if reference_number == number:
            continue
        reference = cars[reference_number]
        counts = counting.get(first) == listed[reference_number]
        problems += [
            UnitRecordsDisagreement(
                number, reference_number, first, part, UnitRecordsProblem.fixed_part_differs, counts
            )
            for part in FIXED_PARTS
            if json_of(getattr(reference, part)) != json_of(getattr(car, part))
        ]
    return problems


def _stage_position(stage: Stage) -> int:
    return list(Stage).index(stage)


def unit_records_problems(
    cars: Sequence[CAR], counting: Mapping[Stage, str], listed: Sequence[str]
) -> list[UnitRecordsDisagreement]:
    """Every way the records ``cars`` of one unit of one run, in the order given, disagree: a stage that differs from
    the one the reference record of the stage keeps, a part of the change that differs from the one the reference
    record states (``CHANGE_PARTS_BY_OWNER_STAGE``; an activity without a table is checked for its stages only), the
    evidence entries a record lacks or keeps differently, and the fixed parts that differ.

    ``counting`` is the digest of the record the run statement lists as counting at each stage (empty when none is
    known), and ``listed`` the digest the statement would list each of ``cars`` by. With no counting record at a
    stage, its reference is the first of ``cars`` that holds it."""
    references = _references(cars, counting, listed)
    problems: list[UnitRecordsDisagreement] = []
    for number, car in enumerate(cars):
        owners = CHANGE_PARTS_BY_OWNER_STAGE.get(car.change.activity, {})
        for stage, record in car.stages.items():
            reference_number = references[stage]
            if reference_number == number:
                continue
            reference = cars[reference_number]
            counts = counting.get(stage) == listed[reference_number]
            if json_of(reference.stages[stage]) != json_of(record):
                problems.append(
                    UnitRecordsDisagreement(
                        number, reference_number, stage, None, UnitRecordsProblem.carried_stage_differs, counts
                    )
                )
            before, now = json_of(reference.change), json_of(car.change)
            problems += [
                UnitRecordsDisagreement(
                    number, reference_number, stage, part, UnitRecordsProblem.change_part_differs, counts
                )
                for part in owners.get(stage, ())
                if before.get(part) != now.get(part)
            ]
    return (
        problems
        + _evidence_problems(cars, references, counting, listed)
        + _fixed_part_problems(cars, references, counting, listed)
    )


def _sentence(found: UnitRecordsDisagreement, digests: Sequence[str]) -> str:
    record, reference = digests[found.number], digests[found.reference_number]
    part = found.part
    if found.problem in _EVIDENCE_PROBLEMS:
        one = found.affected == 1
        noun, ordinal, pronoun = ("entry", "only", "it") if one else ("entries", "first", "them")
        if found.problem is UnitRecordsProblem.evidence_entry_missing:
            return (
                f"Record {record} lacks {found.affected} evidence {noun} that record {reference} keeps; "
                f"the {ordinal} path is in part."
            )
        return (
            f"Record {record} keeps {found.affected} evidence {noun} with other content than record {reference} "
            f"gives {pronoun}; the {ordinal} path is in part."
        )
    if found.problem is UnitRecordsProblem.fixed_part_differs:
        return (
            f"Records {record} and {reference} hold the {part} part differently, "
            "though it does not change between the records of a unit."
        )
    if found.part is None:
        return f"Records {record} and {reference} hold the {found.stage.value} stage differently."
    return f"Records {record} and {reference} state the {part} of the change differently."


def _counting(statement: RunClosePredicate | None, car: CAR) -> dict[Stage, str]:
    """The digest of the record the run statement lists as counting at each stage of ``car``'s unit."""
    units = [] if statement is None else [unit for unit in statement.units if unit.unit == car.unit]
    return {
        Stage(stage.stage): digest
        for unit in units
        for stage in unit.stages
        if (digest := stage.counting_record) is not None
    }


def _accepted(statement: RunClosePredicate | None, car: CAR) -> set[str]:
    """The digests of the records the run statement lists as accepted at any stage of ``car``'s unit."""
    units = [] if statement is None else [unit for unit in statement.units if unit.unit == car.unit]
    return {accepted.digest for unit in units for stage in unit.stages for accepted in stage.accepted_records}


def unit_records_finding(
    car: CAR,
    others: Sequence[CAR],
    statement: RunClosePredicate | None,
    unpackaged_paths: Mapping[str, str] | None,
) -> UnitRecordsFinding | None:
    """What comparing ``car`` with ``others``, the other records the verifier was given, gives, with ``statement``
    the predicate of the run statement the verifier read, or None when it read none. ``unpackaged_paths`` are given
    exactly when ``car`` is a packaged record: the statement names such a record by the digest of the record it was
    packaged from, which is how the statement's counting record is matched with it.

    Only the other records of ``car``'s unit and run are compared, each once (a record given twice is dropped by its
    digest). The result is none when no such record remains. The records are put in order by the stages they hold,
    fewest first, and by their digests, so the result does not depend on the order ``others`` is given in. Raises
    ``RuntimeError`` when more than ``MAX_UNIT_RECORDS`` such records are given."""
    mine = record_digest_of(car)
    same: dict[str, CAR] = {}
    for other in others:
        if (other.run.id, other.unit) == (car.run.id, car.unit) and (digest := record_digest_of(other)) != mine:
            same[digest] = other
    if not same:
        return None
    if len(same) > MAX_UNIT_RECORDS:
        raise RuntimeError(
            f"a verifier compares at most {MAX_UNIT_RECORDS} other records of a unit and run, and was given {len(same)}"
        )
    # A packaged record is compared as the record it was packaged from, so the paths of its evidence agree with the
    # others'. The other records are given as they were written, with no paths to put back.
    compared_car = car if unpackaged_paths is None else unpackaged_record(car, unpackaged_paths)
    group = sorted([(mine, compared_car), *same.items()], key=lambda each: (len(each[1].stages), each[0]))
    cars = [record for _, record in group]
    digests = [digest for digest, _ in group]
    named = None if unpackaged_paths is None else unpackaged_record_digest(car, unpackaged_paths)
    listed = [named if digest == mine and named is not None else digest for digest in digests]
    found = unit_records_problems(cars, _counting(statement, car), listed)
    accepted = _accepted(statement, car)
    return UnitRecordsFinding(
        compared=[
            ComparedRecord(
                digest=digest, under_verification=digest == mine, listed_by_the_run_statement=each in accepted
            )
            for digest, each in zip(digests, listed, strict=True)
        ],
        disagreements=[
            UnitRecordDisagreement(
                reason=each.problem,
                stage=each.stage,
                part=each.part,
                affected=each.affected,
                record=digests[each.number],
                reference=digests[each.reference_number],
                reference_counts=each.reference_counts,
                sentence=_sentence(each, digests),
            )
            for each in found
        ],
    )
