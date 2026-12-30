"""What a reader found in the files of an audit package, as the input of the population table and the period report.

A reader reads the package's run statements and records, checks each, and gives what it found here. The table and the
report only arrange these findings: they verify nothing again, and they never read a file.

A reader works in this order for each run folder: it verifies the run statement, reads each record and compares it with
the run statement, finds the run's problems (``runs.run_problems``), and only then checks the records. A run is relied
on only when its run statement was verified and its folder has no problem; a record of any other run has no report.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from iltero_schemas.audit_package.read_package import ReadAuditPackage
from iltero_schemas.audit_package.runs import PackagedRun, RunProblem, packaged_runs
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.report_trust import WITH_A_PROBLEM_REASONS
from iltero_schemas.models.common.verification import VerificationReport
from iltero_schemas.models.common.verification_states import SIGNING_KEY_NOT_HELD
from iltero_schemas.statement.verify import VerifiedRunStatement

if TYPE_CHECKING:
    from iltero_schemas.run_list.population import PackagePopulation

__all__ = [
    "NotCheckedBecause",
    "REASONS_NOT_COUNTED_IN_A_PACKAGE",
    "RecordReading",
    "RunReading",
    "no_statement_reasons",
    "require_readings_of",
]

# Why a record has no verification report: it could not be read as a record; the reader read the record but could not
# finish checking it; the run's own folder did not hold, so the reader checked none of its records; or a file it cites
# is neither in the package nor given beside it. When more than one applies, the first of these in this order is given:
# ``record_not_read``, ``check_did_not_finish``, ``run_not_checked``, ``cited_files_not_held``. So
# ``cited_files_not_held`` is given only in a run that is relied on. A record reads ``check_did_not_finish`` exactly
# when its run has the problem ``run_check_did_not_finish`` and the record could be read.
NotCheckedBecause = Literal["record_not_read", "cited_files_not_held", "run_not_checked", "check_did_not_finish"]


# The trust level reasons of a record a package's table and report state nothing of: those of a record with a problem,
# and the one of a record whose served bundle names a signing key the reader does not hold.
REASONS_NOT_COUNTED_IN_A_PACKAGE = WITH_A_PROBLEM_REASONS | {SIGNING_KEY_NOT_HELD[1]}


@dataclass(frozen=True)
class RecordReading:
    """What a reader found in the record of one unit folder.

    ``unit`` is the unit the folder is named by. ``record_file_digest`` is the digest the package lists for the record
    file. ``car`` is the record, or None when it could not be read. ``report`` is the verification report the reader
    wrote for the record, or None when the reader did not check it; ``not_checked_because`` says why, and is set
    exactly when ``report`` is None. ``files_not_held`` is how many files the record cites that are neither in the
    package nor given beside it; zero when the reader found them all, could not read the record, or did not open its
    cited files because the record failed its own integrity check (the reader never opens the cited files of such a
    record).
    """

    unit: str
    record_file_digest: str
    car: CAR | None
    report: VerificationReport | None
    not_checked_because: NotCheckedBecause | None
    files_not_held: int

    def __post_init__(self) -> None:
        if (self.report is None) != (self.not_checked_because is not None):
            raise RuntimeError("a record reading has a reason it was not checked exactly when it has no report")

    @property
    def has_a_problem(self) -> str | None:
        """The trust level reason of the record when the reader checked it and the record failed a check or the server
        could not check it (``WITH_A_PROBLEM_REASONS``: its files do not hold together with its integrity, the server
        refused it or could not check it, its run statement does not hold for it or names a key the reader does not
        hold, or the records of its unit
        disagree, or a file given for another record the run statement accepts for its unit is not that record,
        ``other_record_wrong_file``), or the reader does not hold the key its served bundle names
        (``signing_key_not_held``), otherwise None. A record whose runtime files were not given
        (``runtime_files_not_given``) or that is missing an accepted record of its unit (``other_records_not_given``)
        has no problem here: it is counted, and the trust level reason in its count key shows why it holds less."""
        if self.report is None or self.report.trust_level.reason not in REASONS_NOT_COUNTED_IN_A_PACKAGE:
            return None
        return self.report.trust_level.reason

    @property
    def claims(self) -> CAR | None:
        """The record whose claims a table or report may state: the record when the reader read it, checked it and it
        had no problem; otherwise None, because what a record that was not checked or had a problem says of itself
        is not the package's word."""
        if self.report is None or self.has_a_problem is not None:
            return None
        return self.car


@dataclass(frozen=True)
class RunReading:
    """What a reader found in one run folder of the package.

    ``packaged`` is the folder. ``statement`` is its run statement when the reader verified it, and None otherwise;
    ``statement_refusal`` is the reason the reader refused the run statement (a reason of
    ``statement.NOT_A_RUN_STATEMENT`` or ``statement.RUN_STATEMENT_DOES_NOT_HOLD``), set only when it did.
    ``problems`` are the ways the folder does not hold (``runs.run_problems``). ``records`` has one reading for each
    unit folder, sorted by unit, and exactly the units of ``packaged.record_files``.

    A run is relied on (``relied_on``) only when ``statement`` is set and ``problems`` is empty, any problem counting.
    A reading raises ``RuntimeError`` when a record of a run that is not relied on has a report, when its records are
    not exactly one for each unit folder of the run, or when both ``statement`` and ``statement_refusal`` are set.
    """

    packaged: PackagedRun
    statement: VerifiedRunStatement | None
    statement_refusal: str | None
    problems: tuple[RunProblem, ...]
    records: tuple[RecordReading, ...]

    def __post_init__(self) -> None:
        if not self.relied_on and any(record.report is not None for record in self.records):
            raise RuntimeError("no record of a run whose statement or folder is not relied on has a report")
        if [record.unit for record in self.records] != sorted(self.packaged.record_files):
            raise RuntimeError("a run reading has one record reading for each unit folder of the run, sorted by unit")
        if self.statement is not None and self.statement_refusal is not None:
            raise RuntimeError("a run reading has a verified run statement or the reason it was refused, never both")

    @property
    def statement_is_its_own(self) -> bool:
        """Whether the run's folder is named by the run of its verified statement: only then is the statement the
        statement of the run the folder is for, so what it says of the run's units may be shown for the folder."""
        return self.statement is not None and self.statement.statement.predicate.run.id == self.packaged.run_id

    @property
    def relied_on(self) -> bool:
        """Whether the reader verified the run's statement and found no problem in the run's folder."""
        return self.statement is not None and not self.problems


def require_readings_of(package: ReadAuditPackage, runs: Sequence[RunReading]) -> None:
    """Raise ``RuntimeError`` unless ``runs`` are the readings of exactly the run folders ``package`` holds, in the
    order of ``packaged_runs``."""
    if [reading.packaged for reading in runs] != packaged_runs(package):
        raise RuntimeError("the readings are of exactly the run folders the package holds, in the order of the package")


def no_statement_reasons(population: PackagePopulation) -> dict[str, str]:
    """The reason the run list gives for each run it lists as ended in the period with no run statement, by run id, for
    the runs the package holds no folder for and the runs whose folder holds no run statement file
    (``PackagePopulation.runs_without_a_statement``, the one source of this rule)."""
    return {run.run_id: run.reason for run in population.runs_without_a_statement}
