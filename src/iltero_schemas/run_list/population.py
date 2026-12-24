"""Whether the runs of an audit package are the runs the run lists of its period list, both ways.

An audit package holds the run statement of each run that ended in its period. A run list names every run the server
opened that was open in a month, and, for each run that ended in it, its run statement's content digest or why it has
none. ``package_population`` compares them for each month the package's period covers: a run the package holds that the
month's run list does not list as ended, and a run the run list lists as ended in the period with a run statement that
the package does not hold, are problems. The run lists are the package's own (``run-lists/<YYYY-MM>.json``, each one
verified or refused by the reader) and any the reader was given beside it. Their chain, and each verified run statement
against them, are checked too (``chain``, ``statements``).

A month whose run list the reader does not hold, or whose run list names no runs because there were too many, is not
checked: that is said, never silently passed. The result also gives, for the runs a run list lists as ended in the
period with no run statement, why they have none, and how many runs of the period's last month were still open when
the period ended or ended after it.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import TypeVar

from iltero_schemas.audit_package.layout import run_list_path
from iltero_schemas.audit_package.read_package import ReadAuditPackage
from iltero_schemas.audit_package.runs import PackagedRun, run_list_files
from iltero_schemas.models.common.fields import nanoseconds_between
from iltero_schemas.models.common.run_list import (
    ListedRun,
    RunListStatement,
    month_before,
    month_label,
    month_of,
    next_month_start,
)
from iltero_schemas.run_list.chain import run_list_chain_problems
from iltero_schemas.run_list.held import foreign_list_problem, listed_runs, run_lists_by_month
from iltero_schemas.run_list.reasons import (
    LISTED_RUN_NOT_PACKAGED,
    MONTH_NOT_ENDED_WHEN_ISSUED,
    NO_RUN_LIST_HELD,
    PACKAGED_RUN_NOT_LISTED,
    RUN_LIST_FILE_REFUSED,
    RUN_LIST_ISSUED_AFTER_THE_PACKAGE,
    RUN_LIST_LEFT_OUT_OF_PACKAGE,
    RUN_LIST_NOT_ITS_MONTH,
    RUN_STATEMENT_NOT_LISTED,
    TOO_MANY_RUNS_TO_LIST,
    RunListError,
    RunListProblem,
)
from iltero_schemas.run_list.statements import listed_statement_problems
from iltero_schemas.run_list.verify import ComparedRunList, Key, VerifiedRunList
from iltero_schemas.statement.verify import VerifiedRunStatement
from iltero_schemas.trust import SigningKey

__all__ = [
    "MonthNotChecked",
    "PackagePopulation",
    "RunWithoutStatement",
    "RunsOpenAfterThePeriod",
    "StatementKey",
    "package_population",
]

StatementKey = TypeVar("StatementKey", bound=SigningKey)


@dataclass(frozen=True)
class MonthNotChecked:
    """A month of the package's period that was not checked against a run list: the first instant of the month, and why
    (a code of ``reasons.MONTH_NOT_CHECKED_REASONS``)."""

    month: str
    reason: str


@dataclass(frozen=True)
class RunWithoutStatement:
    """A run a run list lists as ended in the package's period with no run statement: its id, when it ended, and the
    reason the run list gives (``run_list.NoStatementReason``). The package holds no folder for the run, or holds a
    folder with no run statement file."""

    run_id: str
    ended_at: str
    reason: str


@dataclass(frozen=True)
class RunsOpenAfterThePeriod:
    """How many runs the run list of the package's last month lists that were still open when the period ended or ended
    after it, and the month."""

    month: str
    count: int


@dataclass(frozen=True)
class PackagePopulation:
    """What comparing an audit package's runs with the run lists found: the problems and the notes; the months checked,
    by the first instant of each; the months not checked; the runs listed as ended in the period with no run statement,
    held in the package or not; the runs the checked months list as ended in the period, sorted by run id, held or not;
    the runs the package holds that no checked month lists as ended (``packaged_runs_not_listed``: a run with a verified
    run statement that is not listed, and, when every month of the period was checked, a run with no verified run
    statement that is not listed); the runs listed and not held; and the runs open after the period (None when the
    period's last month was not checked)."""

    problems: list[RunListProblem] = field(default_factory=list)
    notes: list[RunListProblem] = field(default_factory=list)
    months_checked: list[str] = field(default_factory=list)
    months_not_checked: list[MonthNotChecked] = field(default_factory=list)
    runs_without_a_statement: list[RunWithoutStatement] = field(default_factory=list)
    runs_open_after_the_period: RunsOpenAfterThePeriod | None = None
    listed_ended_runs: tuple[ListedRun, ...] = ()
    packaged_runs_not_listed: tuple[str, ...] = ()
    listed_runs_not_packaged: tuple[str, ...] = ()


def _months_of(period_start: str, period_end: str) -> list[str]:
    """The first instant of each calendar month the period, from ``period_start`` to ``period_end`` (not included),
    covers."""
    last = month_of(period_end)
    if nanoseconds_between(last, period_end) == 0:
        last = month_before(last)
    months = [month_of(period_start)]
    while months[-1] < last:
        months.append(next_month_start(months[-1]))
    return months


def _file_problems(
    package: ReadAuditPackage, files: Mapping[str, VerifiedRunList[Key] | RunListError]
) -> tuple[list[RunListProblem], list[VerifiedRunList[Key]]]:
    """The problems of the run list files of the package, and the run lists that are verified and named for their
    month. ``ValueError`` when ``files`` are not exactly the package's run list files."""
    if set(files) != {file.name for file in run_list_files(package)}:
        raise ValueError("a package's run lists are read exactly for the run list files the package holds")
    problems: list[RunListProblem] = []
    held: list[VerifiedRunList[Key]] = []
    predicate = package.statement.predicate
    for path, read in sorted(files.items()):
        if isinstance(read, RunListError):
            problems.append(RunListProblem(RUN_LIST_FILE_REFUSED, f"the run list file {path} is refused: {read}"))
            continue
        listed = read.statement.predicate
        month = month_label(listed.period_start)
        if path != run_list_path(listed.period_start):
            problems.append(
                RunListProblem(
                    RUN_LIST_NOT_ITS_MONTH,
                    f"the run list file {path} holds the run list for {month}, not the month its name gives",
                )
            )
        elif (another := foreign_list_problem(listed, predicate.organization_id, predicate.server)) is not None:
            problems.append(another)
        else:
            held.append(read)
    return problems, held


def _left_out(
    package: ReadAuditPackage,
    given: Sequence[VerifiedRunList[Key]],
    packaged: Sequence[VerifiedRunList[Key]],
    months: Sequence[str],
) -> list[RunListProblem]:
    """The run lists the reader was given for a month of the period that were issued before the package and are not in
    it."""
    held_months = {each.statement.predicate.period_start for each in packaged}
    return [
        RunListProblem(
            RUN_LIST_LEFT_OUT_OF_PACKAGE,
            f"the run list for {month_label(each.statement.predicate.period_start)}, issued at "
            f"{each.statement.predicate.issued_at} before the package, is not in the package",
        )
        for each in given
        if each.statement.predicate.period_start in months
        and each.statement.predicate.period_start not in held_months
        and nanoseconds_between(each.statement.predicate.issued_at, package.statement.predicate.issued_at) > 0
    ]


def _issued_after(package: ReadAuditPackage, lists: Sequence[VerifiedRunList[Key]]) -> list[RunListProblem]:
    """The run lists in the package for a month of the period that say they were issued after the package, so one of the
    two issue times is wrong. They are still used. A run list given beside the package is not checked this way: a
    run list issued after the package is the one to give for a month the package could not cover."""
    issued_at = package.statement.predicate.issued_at
    return [
        RunListProblem(
            RUN_LIST_ISSUED_AFTER_THE_PACKAGE,
            f"the run list for {month_label(each.statement.predicate.period_start)} says it was issued at "
            f"{each.statement.predicate.issued_at}, after the package, which says it was issued at {issued_at}",
        )
        for each in lists
        if nanoseconds_between(issued_at, each.statement.predicate.issued_at) > 0
    ]


def _month_not_checked(month: str, held: Mapping[str, RunListStatement], issued_at: str) -> MonthNotChecked:
    """Why ``month``, one the reader holds no usable run list for, was not checked: ``too_many_runs_to_list`` when a run
    list is held that names no runs; otherwise ``month_not_ended_when_issued`` when the month ends after ``issued_at``;
    otherwise ``no_run_list_held``."""
    if month in held:
        return MonthNotChecked(month, TOO_MANY_RUNS_TO_LIST)
    if nanoseconds_between(issued_at, next_month_start(month)) > 0:
        return MonthNotChecked(month, MONTH_NOT_ENDED_WHEN_ISSUED)
    return MonthNotChecked(month, NO_RUN_LIST_HELD)


def _ended_in_the_period(package: ReadAuditPackage, ended_at: str) -> bool:
    predicate = package.statement.predicate
    return (
        nanoseconds_between(predicate.period_start, ended_at) >= 0
        and nanoseconds_between(ended_at, predicate.period_end) > 0
    )


def _runs_without_a_statement(
    held: Mapping[str, RunListStatement], package: ReadAuditPackage, runs: Sequence[PackagedRun]
) -> list[RunWithoutStatement]:
    """The runs the checked months list as ended in the package's period with no run statement, by month and run id: the
    runs the package holds no folder for, and the runs whose folder holds no run statement file. A run whose folder
    holds a run statement file is not one: the statement exists, even if the reader refused it."""
    with_a_file = {each.run_id for each in runs if each.statement_path is not None}
    return [
        RunWithoutStatement(run.run_id, run.end.ended_at, run.end.no_statement_reason)
        for month in sorted(held)
        for run in held[month].predicate.runs
        if run.end is not None
        and run.end.no_statement_reason is not None
        and _ended_in_the_period(package, run.end.ended_at)
        and run.run_id not in with_a_file
    ]


def _listed_ended_runs(held: Mapping[str, RunListStatement], package: ReadAuditPackage) -> tuple[ListedRun, ...]:
    """The runs the checked months list as ended in the package's period, sorted by run id."""
    return tuple(
        sorted(
            (
                run
                for month in held
                for run in held[month].predicate.runs
                if run.end is not None and _ended_in_the_period(package, run.end.ended_at)
            ),
            key=lambda run: run.run_id,
        )
    )


def _runs_open_after_the_period(
    held: Mapping[str, RunListStatement], package: ReadAuditPackage, last_month: str
) -> RunsOpenAfterThePeriod | None:
    """How many runs of the last month's run list were open when the period ended or ended after it; None when that
    month was not checked."""
    if last_month not in held:
        return None
    period_end = package.statement.predicate.period_end
    count = sum(
        1
        for run in held[last_month].predicate.runs
        if nanoseconds_between(run.opened_at, period_end) > 0
        and (run.end is None or nanoseconds_between(period_end, run.end.ended_at) >= 0)
    )
    return RunsOpenAfterThePeriod(month_label(last_month), count)


def _listed_not_packaged(
    held: Mapping[str, RunListStatement], package: ReadAuditPackage, runs: Sequence[PackagedRun]
) -> list[tuple[str, ListedRun]]:
    """The runs a checked month lists as ended in the package's period with a run statement that the package holds no
    folder for, each with the month that lists it."""
    packaged = {each.run_id for each in runs}
    return [
        (month, run)
        for month in sorted(held)
        for run in held[month].predicate.runs
        if run.end is not None
        and run.end.statement_content_digest is not None
        and _ended_in_the_period(package, run.end.ended_at)
        and run.run_id not in packaged
    ]


def _packaged_not_listed(
    held: Mapping[str, RunListStatement], statements: Mapping[str, VerifiedRunStatement[StatementKey]]
) -> list[tuple[str, str]]:
    """The runs the package holds that a checked month does not list as ended, each as its id and when it ended."""
    found = []
    for run_id, verified in sorted(statements.items()):
        ended_at = verified.statement.predicate.run.ended_at
        runs = listed_runs(held, month_of(ended_at))
        if runs is not None and (run_id not in runs or runs[run_id].end is None):
            found.append((run_id, ended_at))
    return found


def _packaged_without_a_statement_not_listed(
    runs: Sequence[PackagedRun],
    statements: Mapping[str, VerifiedRunStatement[StatementKey]],
    listed_ended: Sequence[ListedRun],
) -> list[str]:
    """The runs the package holds with no verified run statement that no checked month lists as ended in the period. It
    is called only when every month of the period was checked; otherwise a month that was not checked may list them."""
    listed = {run.run_id for run in listed_ended}
    return [each.run_id for each in runs if each.run_id not in statements and each.run_id not in listed]


def package_population(
    package: ReadAuditPackage,
    runs: Sequence[PackagedRun],
    statements: Mapping[str, VerifiedRunStatement[StatementKey]],
    packaged_lists: Mapping[str, VerifiedRunList[Key] | RunListError],
    given_lists: Sequence[VerifiedRunList[Key]] = (),
    compared_lists: Sequence[ComparedRunList[Key]] = (),
) -> PackagePopulation:
    """What comparing the runs of the audit package ``package`` with its run lists and the run lists the reader
    was given beside it, ``given_lists``, found. ``compared_lists`` are run lists read only to compare with their
    re-issues (``verify.read_run_list_for_comparison``); they are never relied on.

    A run list given of another organization or server than the package is a problem and is not used.

    ``runs`` are the package's run folders (``audit_package.packaged_runs``); ``statements`` are the run statements the
    reader verified, by the run id of the folder that holds each one (a statement of a run other than the one its folder
    is named by is not used: it says nothing of the folder's run); ``packaged_lists`` is what the reader read of each
    file under ``run-lists/``, by its path: the verified run list, or the ``RunListError`` that refused it. It raises
    ``ValueError`` when ``packaged_lists`` are not exactly the files under ``run-lists/``.

    The problems are, in this order: those of the run list files; those of the given run lists; the chain of the lists
    the reader holds (``chain.run_list_chain_problems``); each verified run statement against them but the one a package
    reports as a run it holds that the run list does not list (``statements.listed_statement_problems``); a run list
    issued before the package, for a month of its period, that is not in it; a run list in the package for a month of
    its period that says it was issued after the package; a run the package holds that a checked
    month does not list as ended; and a run a checked month lists as ended in the period with a run statement that the
    package does not hold.
    """
    statements = {run_id: each for run_id, each in statements.items() if each.statement.predicate.run.id == run_id}
    file_problems, packaged = _file_problems(package, packaged_lists)
    predicate = package.statement.predicate
    given_problems = [
        problem
        for each in given_lists
        if (problem := foreign_list_problem(each.statement.predicate, predicate.organization_id, predicate.server))
        is not None
    ]
    given = [
        each
        for each in given_lists
        if foreign_list_problem(each.statement.predicate, predicate.organization_id, predicate.server) is None
    ]
    packaged_payloads = {each.payload for each in packaged}
    lists = [*packaged, *[each for each in given if each.payload not in packaged_payloads]]
    months = _months_of(predicate.period_start, predicate.period_end)
    held, _ = run_lists_by_month(lists, predicate.organization_id, predicate.server)
    found = listed_statement_problems(
        lists, list(statements.values()), organization_id=predicate.organization_id, server=predicate.server
    )
    checked = [month for month in months if listed_runs(held, month) is not None]
    checked_held = {month: held[month] for month in checked}
    not_listed = _packaged_not_listed(checked_held, statements)
    not_packaged = _listed_not_packaged(checked_held, package, runs)
    listed_ended = _listed_ended_runs(checked_held, package)
    unlisted = {run_id for run_id, _ in not_listed}
    if len(checked) == len(months):
        unlisted |= set(_packaged_without_a_statement_not_listed(runs, statements, listed_ended))
    problems = [
        *file_problems,
        *given_problems,
        *run_list_chain_problems(lists, compared_lists),
        *[problem for problem in found.problems if problem.reason != RUN_STATEMENT_NOT_LISTED],
        *_left_out(package, given, packaged, months),
        *_issued_after(package, [each for each in packaged if each.statement.predicate.period_start in months]),
        *[
            RunListProblem(
                PACKAGED_RUN_NOT_LISTED,
                f"run {run_id}, which ended at {ended_at}, is in the package, and the run list for "
                f"{month_label(month_of(ended_at))} does not list it with an end",
            )
            for run_id, ended_at in not_listed
        ],
        *[
            RunListProblem(
                LISTED_RUN_NOT_PACKAGED,
                f"run {run.run_id}, which the run list for {month_label(month)} lists as ended at "
                f"{run.end.ended_at} with a run statement, is not in the package",
            )
            for month, run in not_packaged
            if run.end is not None
        ],
    ]
    return PackagePopulation(
        problems=problems,
        notes=list(found.notes),
        months_checked=checked,
        months_not_checked=[
            _month_not_checked(month, held, predicate.issued_at) for month in months if month not in checked
        ],
        runs_without_a_statement=_runs_without_a_statement(checked_held, package, runs),
        runs_open_after_the_period=_runs_open_after_the_period(checked_held, package, months[-1]),
        listed_ended_runs=listed_ended,
        packaged_runs_not_listed=tuple(sorted(unlisted)),
        listed_runs_not_packaged=tuple(sorted(run.run_id for _, run in not_packaged)),
    )
