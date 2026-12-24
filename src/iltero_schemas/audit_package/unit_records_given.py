"""The other accepted records of a unit that a record in an audit package is compared with, found in the package and
beside it.

A run statement lists the digest of each record the server accepted for a unit, the one that counts at each stage and
the ones a later attempt replaced. A package holds them under its run's ``other-records`` folder
(``layout.other_record_path``); a reader may also be given them beside the package, keyed as a store keeps them
(``layout.record_store_key``, ``<run id>/<hex digest>/car.json``). ``unit_records_given`` looks in the package first and
beside it second: it opens only the exact path or key a listed digest gives, and never follows a path written inside a
record. Every file, wherever it comes from, goes through the same checks. What it finds is what a reader gives
``verification_report`` as ``other_records``, with ``every_accepted_record_required`` true.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from iltero_schemas.audit_package.layout import other_record_path, record_store_key
from iltero_schemas.audit_package.other_record_file import record_in, why_not_that_record
from iltero_schemas.audit_package.runs import PackagedRun
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.report_unit_records import MAX_UNIT_RECORDS
from iltero_schemas.statement.verify import Key, VerifiedRunStatement
from iltero_schemas.verifier.unit_records import accepted_records, record_digest_of

__all__ = ["OtherRecordProblem", "UnitRecordsGiven", "unit_records_given"]


@dataclass(frozen=True)
class OtherRecordProblem:
    """Why the file held or given for the accepted record ``digest`` is not that record: ``reason`` is one of
    ``reasons.OTHER_RECORD_PROBLEMS`` and ``problem`` a sentence that says it."""

    reason: str
    problem: str
    digest: str


def _problem_sentence(code: str, digest: str, path: str, given: bool) -> str:
    """The sentence that says why the file at ``path`` for the accepted record ``digest`` is not that record, for the
    code ``record_in`` gives. ``given`` is true for a file given beside the package and false for one in the package."""
    source = f"{'given beside' if given else 'in'} the package"
    why = why_not_that_record(code)
    return f"The file {path} for the record {digest}, {source}, is not that record, because {why}."


def _read(data: bytes, digest: str, path: str, *, given: bool) -> CAR | OtherRecordProblem:
    """The record the file ``data`` at ``path`` holds for the accepted record ``digest``, or why it is not that
    record. ``given`` says whether it was given beside the package."""
    outcome = record_in(data, digest)
    if isinstance(outcome, CAR):
        return outcome
    return OtherRecordProblem(outcome, _problem_sentence(outcome, digest, path, given), digest)


@dataclass(frozen=True)
class UnitRecordsGiven:
    """What looking for the other accepted records of a unit in a package and beside it found.

    ``records`` are the records to compare, as they were written: the ones that count first, then the ones a later
    attempt replaced, at most ``MAX_UNIT_RECORDS``. ``not_given`` are the digests of accepted records the package does
    not hold and no file was given for. ``over_the_limit`` are the digests of those left unread because
    ``MAX_UNIT_RECORDS`` records were already found: a reader gives them to ``verification_report`` as
    ``records_not_read``. ``problems`` are the files held or given that are not the record they stand for; such a
    record is not in ``records``."""

    records: tuple[CAR, ...]
    not_given: tuple[str, ...]
    over_the_limit: tuple[str, ...]
    problems: tuple[OtherRecordProblem, ...]

    @property
    def digests_of_wrong_files(self) -> tuple[str, ...]:
        """The digests of the accepted records for which the file given is not that record: what a reader gives
        ``verification_report`` as ``records_given_with_a_wrong_file``."""
        return tuple(each.digest for each in self.problems)


def _record_of_package(
    packaged: PackagedRun, unit: str, digest: str, files: Mapping[str, bytes]
) -> CAR | OtherRecordProblem | None:
    """The record the package holds for the accepted record ``digest`` of ``unit``: the record, why the file at its
    path is not that record, or None when the package lists no file there. A file the package lists that ``files`` does
    not hold is ``RuntimeError``: the archive read refuses a package that lacks a listed file, so a reader that gives a
    package here has read every file."""
    path = other_record_path(packaged.run_id, unit, digest)
    if path not in {file.name for file in packaged.other_record_files.get(unit, ())}:
        return None
    try:
        data = files[path]
    except KeyError:
        raise RuntimeError(f"the package lists the file {path} but the reader does not hold it") from None
    return _read(data, digest, path, given=False)


def unit_records_given(
    car: CAR,
    packaged: PackagedRun,
    statement: VerifiedRunStatement[Key],
    *,
    files: Mapping[str, bytes],
    given: Mapping[str, bytes],
) -> UnitRecordsGiven:
    """The other accepted records of ``car``'s unit that the package and ``given`` hold, for the run folder ``packaged``
    whose verified run statement is ``statement``.

    Each record the statement lists as accepted for the unit, other than ``car`` itself (left out by its digest, and by
    the digest the package lists its file by), is looked for first in ``files``, the files of the package by path, at
    ``layout.other_record_path`` when the package lists a file there, and then in ``given`` at
    ``record_store_key(run id, digest)``. A file in the package that is not that record is a problem and ``given``
    is not asked for it: the package holds what it holds. A file the package lists that ``files`` does not hold is
    ``RuntimeError``, not a reason to look in ``given``.
    The records that count at a stage come before those a later attempt replaced, so the limit of
    ``MAX_UNIT_RECORDS`` never leaves out one that counts; each key is asked for once, and none after the limit is
    reached (those are in ``over_the_limit``). ``given`` may open a file only when asked: a ``KeyError`` means the file
    is not given, and other errors pass through. ``given`` must enforce its own limit on what it reads: the size check
    here bounds only what is parsed. A file is the record it stands for only when it is at most
    ``MAX_OTHER_RECORD_BYTES``, is strict JSON in the canonical form, is read as a record with its integrity checks on,
    and has the digest it was given for, as bytes and as a record (``verifier.record_digest_of``); any other file is a
    problem, and its record is not compared."""
    own = {record_digest_of(car)}
    listed = packaged.record_files.get(car.unit)
    if listed is not None:
        own.add(listed.prefixed_digest)
    wanted = [each for each in accepted_records(statement.statement.predicate, car.unit) if each.digest not in own]
    ordered = [*(each for each in wanted if each.counts), *(each for each in wanted if not each.counts)]
    records: list[CAR] = []
    not_given: list[str] = []
    over_the_limit: list[str] = []
    wrong_files: list[OtherRecordProblem] = []
    for each in ordered:
        if len(records) == MAX_UNIT_RECORDS:
            over_the_limit.append(each.digest)
            continue
        outcome = _record_of_package(packaged, car.unit, each.digest, files)
        if outcome is None:
            key = record_store_key(packaged.run_id, each.digest)
            try:
                data = given[key]
            except KeyError:
                not_given.append(each.digest)
                continue
            outcome = _read(data, each.digest, key, given=True)
        if isinstance(outcome, OtherRecordProblem):
            wrong_files.append(outcome)
        else:
            records.append(outcome)
    return UnitRecordsGiven(tuple(records), tuple(not_given), tuple(over_the_limit), tuple(wrong_files))
