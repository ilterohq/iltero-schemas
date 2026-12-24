"""The runs of an audit package that was read whole: which files sit in which run's folder, and the ways a run's folder
does not hold with the package's statement and with its own run statement.

``packaged_runs`` sorts the listed paths under ``RUNS_FOLDER`` by run folder: each folder's run statement, the listed
record of each unit folder, the other accepted records of each unit (``layout.other_record_path``), and every other
file of the folder, which a record of the run should cite (the run statement's timestamp, directly in the folder, is
let off).
``run_list_files`` gives the files under ``RUN_LISTS_FOLDER``, one run list for each month. ``server_files`` gives the
files outside ``RUNS_FOLDER`` and ``RUN_LISTS_FOLDER``, the files the server added to a signed package; an unsigned
package lists none. The contract defines no meaning
for them, so a reader checks only their digest and size, which the archive read already did.

``run_problems`` checks one run's folder once its run statement is verified and each of its records is read. It finds
the ways the folder is not the run the package says it holds, the run statement's organization and server among them.
A problem does not stop the check of the others. A reader reports each problem and relies on nothing in the run's
folder it found one in: it reads each record and compares it with the run statement, finds the run's problems, and only
then checks the records, none of which it checks when the run has a problem. Any problem counts. A reader that could not
finish checking a run gives ``RUN_CHECK_DID_NOT_FINISH`` itself; ``run_problems`` never returns it.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from iltero_schemas.audit_package.layout import (
    OTHER_RECORDS_FOLDER,
    RECORD_FILE_NAME,
    RUN_LISTS_FOLDER,
    RUN_STATEMENT_FILE_NAME,
    RUN_STATEMENT_TIMESTAMP_FILE_NAME,
    RUNS_FOLDER,
    UNITS_FOLDER,
    digest_named_by_other_record_file,
)
from iltero_schemas.audit_package.other_record_file import record_in, why_not_that_record
from iltero_schemas.audit_package.read_package import ReadAuditPackage
from iltero_schemas.audit_package.reasons import (
    ACCEPTED_RECORD_NOT_PACKAGED,
    FILE_CITED_BY_NO_RECORD,
    OTHER_RECORD_IS_THE_UNIT_SUBJECT,
    OTHER_RECORD_NOT_LISTED_AS_ACCEPTED,
    OTHER_RECORD_NOT_NAMED_BY_ITS_DIGEST,
    OTHER_RECORD_WRONG_FILE_IN_THE_PACKAGE,
    RECORD_NOT_LISTED_AS_ACCEPTED,
    RECORD_NOT_READ,
    RUN_CHECK_DID_NOT_FINISH,
    RUN_ENDED_OUTSIDE_THE_PERIOD,
    RUN_FOLDER_NOT_NAMED_BY_THE_RUN,
    RUN_OF_ANOTHER_ORGANIZATION,
    RUN_OF_ANOTHER_SERVER,
    RUN_STATEMENT_MISSING,
    UNIT_FOLDER_NOT_NAMED_BY_ITS_UNIT,
)
from iltero_schemas.audit_package.verify import VerifiedAuditPackageStatement
from iltero_schemas.models.common.audit_package import AuditPackageDescription, PackageFile
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.fields import nanoseconds_between
from iltero_schemas.models.common.run_statement import ACCEPTED_LISTINGS, RunStatement
from iltero_schemas.statement.differences import RecordComparison
from iltero_schemas.statement.verify import Key, VerifiedRunStatement
from iltero_schemas.verifier.unit_records import accepted_records

__all__ = [
    "PackagedRun",
    "RECORD_PARTS",
    "RUN_CHECK_DID_NOT_FINISH_PROBLEM",
    "RecordNotRead",
    "RecordRead",
    "RunProblem",
    "packaged_runs",
    "run_list_files",
    "run_problems",
    "server_files",
]

# The parts of the path of a unit's record inside a run folder: ``units``, the unit and the record's file name; and of
# another accepted record of a unit: ``other-records``, the unit and the file name.
RECORD_PARTS = 3


@dataclass(frozen=True)
class PackagedRun:
    """A run's folder: the run id its folder is named by, the path of its run statement (None when it holds none), the
    listed record of each unit folder by the unit its folder is named by, the files of the other accepted records of
    each unit (``layout.other_record_path``) by the unit and sorted by path, and the paths of every other file in the
    folder, which the records of the run cite."""

    run_id: str
    statement_path: str | None
    record_files: Mapping[str, PackageFile]
    other_record_files: Mapping[str, tuple[PackageFile, ...]]
    other_file_paths: tuple[str, ...]

    @property
    def folder(self) -> str:
        """The path of the run's folder, which the paths a record cites are counted from."""
        return f"{RUNS_FOLDER}/{self.run_id}"

    @property
    def record_paths(self) -> dict[str, str]:
        """The path of the record of each unit folder, by the unit its folder is named by."""
        return {unit: file.name for unit, file in self.record_files.items()}


@dataclass(frozen=True)
class RecordRead:
    """A record of a unit folder that was read: the unit the record names, what comparing it with its run statement
    found (``statement.compare_record``) and the paths it cites, as it names them."""

    unit: str
    comparison: RecordComparison
    cited_paths: frozenset[str]

    @classmethod
    def of(cls, car: CAR, comparison: RecordComparison) -> RecordRead:
        """The record ``car``, compared as ``comparison``."""
        return cls(car.unit, comparison, frozenset(ref.path for ref in car.evidence_refs))


@dataclass(frozen=True)
class RecordNotRead:
    """The mark of a record of a unit folder that could not be read as a record even with its integrity checks skipped.
    A record that fails its own integrity checks is read again with them skipped and given as a ``RecordRead``; the
    files it cites are never opened."""


@dataclass(frozen=True)
class RunProblem:
    """One way a run's folder does not hold: a code of ``reasons.RUN_PROBLEMS`` and a sentence."""

    reason: str
    problem: str


# The problem a reader gives a run whose records it could not finish checking; ``run_problems`` never returns it.
RUN_CHECK_DID_NOT_FINISH_PROBLEM: Final = RunProblem(
    RUN_CHECK_DID_NOT_FINISH, "the reader could not finish checking the run's records"
)


def server_files(verified: VerifiedAuditPackageStatement[Key]) -> list[PackageFile]:
    """The listed files outside ``RUNS_FOLDER`` and ``RUN_LISTS_FOLDER``, which the server added, in the statement's
    order."""
    return [
        file for file in verified.statement.subject if file.name.split("/", 1)[0] not in (RUNS_FOLDER, RUN_LISTS_FOLDER)
    ]


def run_list_files(package: ReadAuditPackage) -> list[PackageFile]:
    """The listed files under ``RUN_LISTS_FOLDER``, the run lists of the package's months, in the statement's order."""
    return [file for file in package.statement.subject if file.name.split("/", 1)[0] == RUN_LISTS_FOLDER]


def packaged_runs(package: ReadAuditPackage) -> list[PackagedRun]:
    """The runs the listed files make, one per folder under ``RUNS_FOLDER``, in the order of the folders' names. A run
    statement is the file ``RUN_STATEMENT_FILE_NAME`` directly in the folder; a record is the file ``RECORD_FILE_NAME``
    in ``units/<unit>/``; another accepted record is a file named ``<64 lowercase hex digits>.json`` in
    ``other-records/<unit>/``; every other file in the folder is one a record should cite, except the run statement's
    timestamp (``RUN_STATEMENT_TIMESTAMP_FILE_NAME``) directly in the folder, which no record cites and which is left
    out."""
    statements: dict[str, str | None] = {}
    records: dict[str, dict[str, PackageFile]] = {}
    other_records: dict[str, dict[str, list[PackageFile]]] = {}
    others: dict[str, list[str]] = {}
    for file in package.statement.subject:
        if file.name.split("/", 1)[0] != RUNS_FOLDER:
            continue
        _, run_id, *rest = file.name.split("/")
        statements.setdefault(run_id, None)
        records.setdefault(run_id, {})
        other_records.setdefault(run_id, {})
        others.setdefault(run_id, [])
        if rest == [RUN_STATEMENT_FILE_NAME]:
            statements[run_id] = file.name
        elif len(rest) == RECORD_PARTS and rest[0] == UNITS_FOLDER and rest[2] == RECORD_FILE_NAME:
            records[run_id][rest[1]] = file
        elif (
            len(rest) == RECORD_PARTS
            and rest[0] == OTHER_RECORDS_FOLDER
            and digest_named_by_other_record_file(rest[2]) is not None
        ):
            other_records[run_id].setdefault(rest[1], []).append(file)
        elif rest == [RUN_STATEMENT_TIMESTAMP_FILE_NAME]:
            continue
        else:
            others[run_id].append(file.name)
    return [
        PackagedRun(
            run_id,
            statements[run_id],
            records[run_id],
            {unit: tuple(sorted(files, key=lambda file: file.name)) for unit, files in other_records[run_id].items()},
            tuple(others[run_id]),
        )
        for run_id in sorted(statements)
    ]


def _unit_problems(folder: str, read: RecordRead | RecordNotRead) -> list[RunProblem]:
    if isinstance(read, RecordNotRead):
        return [RunProblem(RECORD_NOT_READ, f"the record in the unit folder {folder} could not be read")]
    if read.unit != folder:
        return [
            RunProblem(
                UNIT_FOLDER_NOT_NAMED_BY_ITS_UNIT,
                f"the unit folder {folder} is not named by the unit of the record it holds, {read.unit}",
            )
        ]
    if read.comparison.listed_as not in ACCEPTED_LISTINGS:
        return [
            RunProblem(
                RECORD_NOT_LISTED_AS_ACCEPTED,
                f"the record in the unit folder {folder} is not one the run statement lists as accepted for unit "
                f"{read.unit}",
            )
        ]
    return []


def _other_record_problems(packaged: PackagedRun, signed: RunStatement, files: Mapping[str, bytes]) -> list[RunProblem]:
    """The problems of the files of the other accepted records ``packaged`` holds, read from ``files``: a file named by
    another digest than the one the package lists it by, a file the run statement does not list as accepted for its
    unit, a file that holds the unit's subject record (which the package keeps in the unit folder only), and a
    file that is not the record its name gives. Each file has one problem at most, and only a file whose name is a
    digest the statement accepts for its unit is read. A file the package lists that ``files`` does not hold is
    ``RuntimeError``."""
    found: list[RunProblem] = []
    subjects = {subject.name: subject.record_digest for subject in signed.subject}
    for unit, listed_files in sorted(packaged.other_record_files.items()):
        accepted = {each.digest for each in accepted_records(signed.predicate, unit)}
        for file in listed_files:
            named = digest_named_by_other_record_file(file.name.rsplit("/", 1)[1])
            if named != file.prefixed_digest:
                found.append(
                    RunProblem(
                        OTHER_RECORD_NOT_NAMED_BY_ITS_DIGEST,
                        f"the record file {file.name} is not named by its own digest: the package lists it with the "
                        f"digest {file.prefixed_digest}",
                    )
                )
            elif named not in accepted:
                found.append(
                    RunProblem(
                        OTHER_RECORD_NOT_LISTED_AS_ACCEPTED,
                        f"the record file {file.name} is not a record the run statement lists as accepted for unit "
                        f"{unit}",
                    )
                )
            elif named in (subjects.get(unit), _listed_digest(packaged, unit)):
                found.append(
                    RunProblem(
                        OTHER_RECORD_IS_THE_UNIT_SUBJECT,
                        f"the record file {file.name} holds the record the run statement names as the subject of unit "
                        f"{unit}, which the package keeps only in the unit folder",
                    )
                )
            else:
                try:
                    data = files[file.name]
                except KeyError:
                    raise RuntimeError(
                        f"the package lists the file {file.name} but the reader does not hold it"
                    ) from None
                outcome = record_in(data, named)
                if not isinstance(outcome, CAR):
                    found.append(
                        RunProblem(
                            OTHER_RECORD_WRONG_FILE_IN_THE_PACKAGE,
                            f"the record file {file.name} is not the record its name gives, because "
                            f"{why_not_that_record(outcome)}",
                        )
                    )
    return found


def _listed_digest(packaged: PackagedRun, unit: str) -> str | None:
    """The digest the package lists for the record file of the unit folder ``unit``, or None when it holds none."""
    listed = packaged.record_files.get(unit)
    return None if listed is None else listed.prefixed_digest


def run_problems(
    packaged: PackagedRun,
    statement: VerifiedRunStatement[Key] | None,
    predicate: AuditPackageDescription,
    records: Mapping[str, RecordRead | RecordNotRead],
    *,
    files: Mapping[str, bytes],
) -> list[RunProblem]:
    """The ways ``packaged``, a run's folder, does not hold with the package's ``predicate`` and the run's
    ``statement``.

    ``statement`` is what ``statement.verify_run_statement`` gave for the statement file of the folder, and None when
    the folder holds none (the one problem then). A statement that function refuses is not given here: the reader
    reports the refusal's reason for the run and checks the folder no further, since nothing in it is the run's.

    ``records`` gives, for each unit folder, what the reader read of its record: ``RecordRead``, the record's unit and
    its comparison with the statement (also for a record that fails its own integrity checks, which the reader reads
    again with them skipped), or ``RecordNotRead``, for bytes that do not read as a record even then. Its keys are
    exactly those of ``packaged.record_files``; ``ValueError`` otherwise. Whether the run statement lists a record as
    accepted for its unit is what the comparison found (``RecordComparison.listed_as``, accepted when it is one of
    ``ACCEPTED_LISTINGS``), so the rule is the comparison's alone.

    The record the package must hold for a unit is the one the run statement names as the unit's subject: the record
    that counts at the latest stage of the unit that accepted one. A unit that accepted none has none. It is checked
    against the digest the package lists for the unit folder's record file, the sha256 of the file the server signed,
    and not against a digest of the record as parsed, so a file that is not that record's canonical form is not one.
    The other accepted records of a unit (``packaged.other_record_files``) are checked by their names and, for each
    whose name is a digest the run statement accepts for the unit, by their bytes in ``files``, the files of the
    package by path, which must hold every file the package lists (``RuntimeError`` otherwise): the name of each
    file must be the digest the package lists the file by and a digest the statement lists as accepted for the unit;
    the file must not be the unit's subject record, which the package keeps only in the unit folder; and
    it must be that record, read as ``unit_records_given`` reads a file (``other_record_file.record_in``), since the
    package would hold a file its own run statement does not describe. A listed record the package does not hold is
    not a problem here: the reader looks for it among the files given beside the package, and reports it when it
    finds none.
    A package holds only files that a record the reader reports on, the one in a unit folder, cites: a file that only an
    other record cites cannot be in the package, and is a file cited by no record in a unit folder.
    The files of the run folder that are not the statement or a record must each be cited by a record in a unit folder;
    this is checked only when every record was read, since a record not read cites nothing known.
    """
    if set(records) != set(packaged.record_files):
        raise ValueError("a run's records are read exactly for the unit folders the run holds")
    if statement is None:
        return [RunProblem(RUN_STATEMENT_MISSING, "the run folder holds no run statement")]
    signed = statement.statement
    run = signed.predicate.run
    found: list[RunProblem] = []
    if run.id != packaged.run_id:
        found.append(
            RunProblem(
                RUN_FOLDER_NOT_NAMED_BY_THE_RUN, "the run folder is not named by the run id its run statement names"
            )
        )
    if (
        nanoseconds_between(predicate.period_start, run.ended_at) < 0
        or nanoseconds_between(run.ended_at, predicate.period_end) <= 0
    ):
        found.append(
            RunProblem(
                RUN_ENDED_OUTSIDE_THE_PERIOD,
                f"the run ended at {run.ended_at}, outside the audit package's period, which starts at "
                f"{predicate.period_start}, a time it includes, and ends at {predicate.period_end}, a time it does not",
            )
        )
    if run.server != predicate.server:
        found.append(RunProblem(RUN_OF_ANOTHER_SERVER, "the run statement's server is not the audit package's server"))
    if run.organization_id != predicate.organization_id:
        found.append(
            RunProblem(
                RUN_OF_ANOTHER_ORGANIZATION,
                "the run statement's organization is not the audit package's organization",
            )
        )
    for folder, read in sorted(records.items()):
        found += _unit_problems(folder, read)
    found += [
        RunProblem(
            ACCEPTED_RECORD_NOT_PACKAGED,
            f"the run statement lists an accepted record of unit {subject.name} that the package does not hold",
        )
        for subject in signed.subject
        if packaged.record_files.get(subject.name) is None
        or packaged.record_files[subject.name].prefixed_digest != subject.record_digest
    ]
    found += _other_record_problems(packaged, signed, files)
    if all(isinstance(read, RecordRead) for read in records.values()):
        cited = {
            f"{packaged.folder}/{path}"
            for read in records.values()
            if isinstance(read, RecordRead)
            for path in read.cited_paths
        }
        found += [
            RunProblem(
                FILE_CITED_BY_NO_RECORD, f"the file {path} in the run folder is cited by no record in a unit folder"
            )
            for path in packaged.other_file_paths
            if path not in cited
        ]
    return found
