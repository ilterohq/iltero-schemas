"""What the records of one unit of one run must agree on.

A run's records are written at different times: the record of a later stage holds the stages before it. Each stage, and
each part of the change a stage is the first to state, belongs to one stage (its owner) and is the same in every record
that holds that stage. The evidence register of each reference record must reappear in every later record, entry by
entry matched by path; a later record may add entries. The parts a record never changes (``FIXED_PARTS``) read the
same as in the record that counts at its first stage. ``unit_records_problems`` lists where the records it is given say
otherwise.

Each stage has one reference record that the others holding the stage are compared with: the record the run statement
lists as the one that counts at that stage, when it is among the records. Otherwise it is the first of the records that
holds the stage and counts at another stage, and failing that the first that holds the stage; neither is known to count
at that stage, and the finding says so.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping, Sequence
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
    UnitRecordRef,
    UnitRecordsFinding,
    UnitRecordsProblem,
)
from iltero_schemas.statement.packaged import unpackaged_record, unpackaged_record_digest

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.run_statement import RunClosePredicate

__all__ = [
    "AcceptedRecord",
    "CHANGE_PARTS_BY_OWNER_STAGE",
    "FIXED_PARTS",
    "UnitRecordsDisagreement",
    "UnitRecordsProblem",
    "accepted_records",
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
    counting at that stage, else the first that holds it and counts at another stage, else the first that holds it."""
    counting_anywhere = set(counting.values())

    def rank(stage: Stage, number: int) -> int:
        if counting.get(stage) == listed[number]:
            return 0
        return 1 if listed[number] in counting_anywhere else 2

    references: dict[Stage, int] = {}
    for number, car in enumerate(cars):
        for stage in car.stages:
            if stage not in references or rank(stage, number) < rank(stage, references[stage]):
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
    cars: Sequence[CAR],
    references: Mapping[Stage, int],
    counting: Mapping[Stage, str],
    listed: Sequence[str],
    replaced: Collection[str],
) -> list[UnitRecordsDisagreement]:
    """Where the evidence register of a record does not hold the entries it must. ``cars`` are in the order
    ``unit_records_finding`` puts them in: fewest stages first, then, among records with as many stages, those the
    statement lists as counting at some stage come first, then by digest. For each reference record, every other record
    that holds a stage it is the reference of is held to it. A record after the reference keeps every entry of the
    reference. When the statement lists the reference as counting at some stage, the reference keeps every entry of a
    record before it, except a record in ``replaced`` (listed as accepted but counting at no stage): a record that
    counts is never held to one, and a replaced record is held to the record that counts, so a lack there is listed but
    never fails the record. A later record may add entries. Each record is listed at most once for each reason, with the
    number of entries affected and the first path, naming as the source the first record that counts at a stage, else
    the first record."""
    problems: dict[tuple[int, UnitRecordsProblem], UnitRecordsDisagreement] = {}
    counting_anywhere = set(counting.values())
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
            elif listed[reference_number] in counting_anywhere and listed[number] not in replaced:
                holder, source = reference_number, number
            else:
                continue
            # The reference record is the one listed as counting, so when it is the holder, the record it is held to
            # is not.
            reference_counts = counts and holder != reference_number
            lacking = _evidence_entries_lacking(cars[holder], cars[source])
            source_counts = listed[source] in counting_anywhere
            for reason in (UnitRecordsProblem.evidence_entry_missing, UnitRecordsProblem.evidence_entry_differs):
                paths = [path for path, kind in lacking if kind is reason]
                if not paths:
                    continue
                # The first source stays, unless it is a record no stage counts and this one counts at a stage.
                kept = problems.get((holder, reason))
                if kept is None or (listed[kept.reference_number] not in counting_anywhere and source_counts):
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
    cars: Sequence[CAR],
    counting: Mapping[Stage, str],
    listed: Sequence[str],
    replaced: Collection[str] = (),
) -> list[UnitRecordsDisagreement]:
    """Every way the records ``cars`` of one unit of one run, in the order given, disagree: a stage that differs from
    the one the reference record of the stage keeps, a part of the change that differs from the one the reference
    record states (``CHANGE_PARTS_BY_OWNER_STAGE``; an activity without a table is checked for its stages only), the
    evidence entries a record lacks or keeps differently, and the fixed parts that differ.

    ``counting`` is the digest of the record the run statement lists as counting at each stage (empty when none is
    known), ``listed`` the digest the statement would list each of ``cars`` by, and ``replaced`` the digests the
    statement lists as accepted but counting at no stage (a record that counts is never held to one). With no counting
    record at a stage among ``cars``, its reference is the first that holds it and counts at another stage, else the
    first that holds it."""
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
        + _evidence_problems(cars, references, counting, listed, replaced)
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
                f"the {ordinal} path is given in the field `part`."
            )
        return (
            f"Record {record} keeps {found.affected} evidence {noun} with other content than record {reference} "
            f"gives {pronoun}; the {ordinal} path is given in the field `part`."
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


@dataclass(frozen=True)
class AcceptedRecord:
    """A record the run statement lists as accepted for a unit: its digest, the first stage that lists it and whether it
    counts at any stage (false for a record a later attempt replaced)."""

    stage: Stage
    digest: str
    counts: bool


def accepted_records(statement: RunClosePredicate, unit: str) -> list[AcceptedRecord]:
    """Every record ``statement`` lists as accepted at any stage of ``unit``, each once, by the first stage that lists
    it, in the order of the lifecycle and then of the statement."""
    found: dict[str, AcceptedRecord] = {}
    for each in statement.units:
        if each.unit != unit:
            continue
        for stage in each.stages:
            for accepted in stage.accepted_records:
                kept = found.get(accepted.digest)
                found[accepted.digest] = AcceptedRecord(
                    Stage(stage.stage) if kept is None else kept.stage,
                    accepted.digest,
                    accepted.counts or (kept is not None and kept.counts),
                )
    return list(found.values())


def _accepted(statement: RunClosePredicate | None, car: CAR) -> set[str]:
    """The digests of the records the run statement lists as accepted at any stage of ``car``'s unit, whether each
    counts there or a later attempt replaced it."""
    return set() if statement is None else {each.digest for each in accepted_records(statement, car.unit)}


def _sorted_refs(records: Iterable[AcceptedRecord]) -> list[UnitRecordRef]:
    ordered = sorted(records, key=lambda each: (_stage_position(each.stage), each.digest))
    return [UnitRecordRef(stage=each.stage, digest=each.digest) for each in ordered]


def unit_records_finding(
    car: CAR,
    others: Sequence[CAR],
    statement: RunClosePredicate | None,
    unpackaged_paths: Mapping[str, str] | None,
    *,
    every_accepted_record_required: bool,
    records_given_with_a_wrong_file: Collection[str],
    records_not_read: Collection[str],
) -> UnitRecordsFinding | None:
    """What comparing ``car`` with ``others``, the other records the verifier was given, gives, with ``statement``
    the predicate of the run statement the verifier read, or None when it read none that verified. ``unpackaged_paths``
    are given exactly when ``car`` is a packaged record: the statement names such a record by the digest of the record
    it was packaged from, which is how the statement's counting record is matched with it.

    Only the other records of ``car``'s unit and run are compared, each once (a record given twice is dropped by its
    digest). The records are put in order by the stages they hold, fewest first; among records that hold as many, the
    ones the statement lists as counting at some stage come before the ones it lists as counting at none (a record a
    later attempt replaced); then by their digests. So the result does not depend on the order ``others`` is given in,
    and among records with as many stages a replaced record never comes before one that counts, whatever its digest.
    Raises ``RuntimeError`` when
    more than ``MAX_UNIT_RECORDS`` such records are given.

    When ``every_accepted_record_required`` and ``statement`` is given, the result is never None, and it names each
    record the statement lists as accepted for the unit, other than ``car``, that is not among the records compared
    (``accepted_records_not_given``). ``records_given_with_a_wrong_file`` are the digests of the accepted records for
    which the verifier was given a file that is not that record: they are named
    (``accepted_records_with_a_wrong_file``), not compared, and not counted as not given. ``records_not_read`` are the
    digests of the accepted records the verifier left unread because it compares at most ``MAX_UNIT_RECORDS`` other
    records: they are named (``accepted_records_not_read``), not compared, and not counted as not given. Each must be a
    record the statement lists as accepted for the unit, and a record of the one list never one of the other, nor
    compared, nor ``car`` itself, or ``RuntimeError`` is raised; so is it when the two lists are not empty and
    ``every_accepted_record_required`` is false. Otherwise the result is None when no other record of
    the unit and run is given, and the three lists are None."""
    if not every_accepted_record_required and (records_given_with_a_wrong_file or records_not_read):
        raise RuntimeError(
            "files given wrongly and records left unread are named only when every accepted record is required"
        )
    mine = record_digest_of(car)
    same: dict[str, CAR] = {}
    for other in others:
        if (other.run.id, other.unit) == (car.run.id, car.unit) and (digest := record_digest_of(other)) != mine:
            same[digest] = other
    accepted = (
        None if statement is None or not every_accepted_record_required else accepted_records(statement, car.unit)
    )
    if not same and accepted is None:
        return None
    if len(same) > MAX_UNIT_RECORDS:
        raise RuntimeError(
            f"a verifier compares at most {MAX_UNIT_RECORDS} other records of a unit and run, and was given {len(same)}"
        )
    # A packaged record is compared as the record it was packaged from, so the paths of its evidence agree with the
    # others'. The other records are given as they were written, with no paths to put back.
    compared_car = car if unpackaged_paths is None else unpackaged_record(car, unpackaged_paths)
    named = None if unpackaged_paths is None else unpackaged_record_digest(car, unpackaged_paths)
    counting = _counting(statement, car)
    counting_anywhere = set(counting.values())

    def listed_by(digest: str) -> str:
        return named if digest == mine and named is not None else digest

    # Fewest stages first. Among records with as many stages, those the statement lists as counting at some stage come
    # before those it lists as counting at none, then by digest, so the order never depends on the digests alone.
    group = sorted(
        [(mine, compared_car), *same.items()],
        key=lambda each: (len(each[1].stages), listed_by(each[0]) not in counting_anywhere, each[0]),
    )
    cars = [record for _, record in group]
    digests = [digest for digest, _ in group]
    listed = [listed_by(digest) for digest in digests]
    accepted_digests = _accepted(statement, car)
    found = unit_records_problems(cars, counting, listed, accepted_digests - counting_anywhere)
    not_given: list[UnitRecordRef] | None = None
    wrong: list[UnitRecordRef] | None = None
    not_read: list[UnitRecordRef] | None = None
    if accepted is not None:
        wrong_digests, unread_digests = set(records_given_with_a_wrong_file), set(records_not_read)
        if not wrong_digests <= {each.digest for each in accepted}:
            raise RuntimeError("a file given for a record the run statement does not list as accepted for the unit")
        if not unread_digests <= {each.digest for each in accepted}:
            raise RuntimeError("a record left unread is not one the run statement lists as accepted for the unit")
        if wrong_digests & set(same):
            raise RuntimeError("a record given a wrong file is not also compared")
        if unread_digests & set(same):
            raise RuntimeError("a record left unread is not also compared")
        if wrong_digests & unread_digests:
            raise RuntimeError("a record left unread is not also given a wrong file")
        if (wrong_digests | unread_digests) & {mine, named}:
            raise RuntimeError(
                "the record under verification is not compared with itself, given a wrong file or left unread"
            )
        others_only = [each for each in accepted if each.digest not in {mine, named}]
        wrong = _sorted_refs(each for each in others_only if each.digest in wrong_digests)
        not_read = _sorted_refs(each for each in others_only if each.digest in unread_digests)
        held = {*same, *listed, *wrong_digests, *unread_digests}
        not_given = _sorted_refs(each for each in others_only if each.digest not in held)
    return UnitRecordsFinding(
        compared=[
            ComparedRecord(
                digest=digest,
                under_verification=digest == mine,
                listed_by_the_run_statement=each in accepted_digests,
                counts_at_a_stage=each in counting.values(),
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
        accepted_records_not_given=not_given,
        accepted_records_with_a_wrong_file=wrong,
        accepted_records_not_read=not_read,
    )
