"""Whether run statements and records agree with the run lists a reader holds.

A run list names every run the server opened that was open in a month, and, for each run that ended in it, the content
digest of its run statement (``statement.statement_content_digest``) or why it has none. ``listed_statement_problems``
checks verified run statements against them, and ``listed_record_problems`` records. A check is made only where the
reader holds the run list of the month in question, and names runs: a month whose run list names none, because there
were too many, checks nothing. A problem does not stop the check of the others.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import TypeVar

from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.fields import nanoseconds_between
from iltero_schemas.models.common.reference_time import REFERENCE_TIME_FROM_THE_SERVER
from iltero_schemas.models.common.run_end import StatementRun
from iltero_schemas.models.common.run_list import (
    NOT_DECIDED_AT_THE_CUT,
    ListedRun,
    ListedRunEnd,
    RunListReference,
    RunListStatement,
    month_label,
    month_of,
)
from iltero_schemas.run_list.held import listed_runs, run_lists_by_month
from iltero_schemas.run_list.payload import run_list_content_digest
from iltero_schemas.run_list.reasons import (
    LISTED_RUN_DIFFERS_FROM_ITS_RECORD,
    LISTED_RUN_DIFFERS_FROM_ITS_STATEMENT,
    LISTED_STATEMENT_DIFFERS,
    RECORD_RUN_NOT_LISTED,
    RUN_STATEMENT_BEFORE_THE_FIRST_RUN_LIST,
    RUN_STATEMENT_NOT_LISTED,
    RUN_STATEMENT_OF_ANOTHER_ORGANIZATION,
    RUN_STATEMENT_OF_ANOTHER_SERVER,
    STATEMENT_DECIDED_AFTER_THE_CUT,
    STATEMENT_NAMES_AN_OLDER_RUN_LIST,
    STATEMENT_NAMES_ANOTHER_RUN_LIST,
    RunListProblem,
)
from iltero_schemas.run_list.verify import Key, VerifiedRunList
from iltero_schemas.statement.payload import statement_content_digest
from iltero_schemas.statement.verify import VerifiedRunStatement
from iltero_schemas.trust import SigningKey

__all__ = ["StatementFindings", "StatementKey", "listed_record_problems", "listed_statement_problems"]

StatementKey = TypeVar("StatementKey", bound=SigningKey)


@dataclass
class StatementFindings:
    """What checking run statements against run lists found: the problems, and the notes, which are no problem."""

    problems: list[RunListProblem] = field(default_factory=list)
    notes: list[RunListProblem] = field(default_factory=list)


def _same_instant(first: str, second: str) -> bool:
    return nanoseconds_between(first, second) == 0


def _differing_fields(entry: ListedRun, end: ListedRunEnd, run: StatementRun) -> list[str]:
    """The fields in which the listed run, which ended as ``end``, differs from the run its run statement names, in the
    order of the run list."""
    differing = [
        name
        for name, listed, stated in (
            ("activity", entry.activity, run.activity),
            ("environment", entry.environment, run.environment),
            ("production", entry.production, run.production),
            ("ending", end.ending, run.ending),
            ("ending_reason", end.ending_reason, run.ending_reason),
        )
        if listed != stated
    ]
    if not _same_instant(entry.opened_at, run.opened_at):
        differing.append("opened_at")
    if not _same_instant(end.ended_at, run.ended_at):
        differing.append("ended_at")
    return differing


def _statement_problems(
    verified: VerifiedRunStatement[StatementKey],
    entry: ListedRun,
    end: ListedRunEnd,
    month: str,
    listed_payload: str | None,
    found: StatementFindings,
) -> None:
    """The ways the run statement ``verified`` differs from the entry ``entry`` of the run list of ``month``, which
    lists its run as ended as ``end`` with the run statement whose payload has the digest ``listed_payload`` (None when
    it lists none). A run statement that was never re-issued is the one listed only if its payload is."""
    run = verified.statement.predicate.run
    if end.statement_content_digest is None and end.no_statement_reason == NOT_DECIDED_AT_THE_CUT:
        found.notes.append(
            RunListProblem(
                STATEMENT_DECIDED_AFTER_THE_CUT,
                f"the run list for {month} lists run {run.id} as not decided at the cut; its run statement was signed "
                "later",
            )
        )
    elif end.statement_content_digest != statement_content_digest(verified.statement) or (
        verified.statement.predicate.replaces is None and listed_payload not in (None, verified.digest)
    ):
        found.problems.append(
            RunListProblem(
                LISTED_STATEMENT_DIFFERS, f"the run list for {month} lists another run statement for run {run.id}"
            )
        )
    found.problems += [
        RunListProblem(
            LISTED_RUN_DIFFERS_FROM_ITS_STATEMENT,
            f"the run list for {month} lists run {run.id} with another {name} than its run statement",
        )
        for name in _differing_fields(entry, end, run)
    ]


def _older_than_the_cut(
    held: Mapping[str, RunListStatement], run: StatementRun, latest: RunListReference | None
) -> RunListProblem | None:
    """The problem when a run list the reader holds was issued before the run ended and the statement of the run names
    no run list, or one of an earlier month: the server had cut it when it signed the statement."""
    cut = [
        statement.predicate
        for statement in held.values()
        if nanoseconds_between(statement.predicate.issued_at, run.ended_at) > 0
    ]
    if not cut:
        return None
    newest = max(cut, key=lambda predicate: predicate.period_start)
    if latest is not None and latest.period_start >= newest.period_start:
        return None
    return RunListProblem(
        STATEMENT_NAMES_AN_OLDER_RUN_LIST,
        f"the run statement of run {run.id} names no run list, or one older than the run list for "
        f"{month_label(newest.period_start)}, which was issued before the run ended",
    )


def listed_statement_problems(
    lists: Sequence[VerifiedRunList[Key]],
    statements: Sequence[VerifiedRunStatement[StatementKey]],
    *,
    organization_id: str,
    server: str,
) -> StatementFindings:
    """Every way a verified run statement of ``statements`` does not agree with the run lists ``lists`` of the
    organization ``organization_id`` and the server ``server``. A run list of another organization or server is a
    problem and is never used. Then, in the order of the statements: its run ended before the organization's first run
    list; it names no run list, or an older one than a run list issued before its run ended; it names another run list
    for a month than the one held; and, where the run list of the month its run ended in is held, its organization or
    server is not the one checked for, its run is not listed with an end, its content digest or payload digest is not
    the listed one, or the run is listed with other values than the statement states. A run listed as not decided at
    the cut, whose statement the reader holds, is a note."""
    held, foreign = run_lists_by_month(lists, organization_id, server)
    found = StatementFindings(problems=foreign)
    if not held:
        return found
    first_month = min(statement.predicate.first_period_start for statement in held.values())
    for verified in statements:
        predicate = verified.statement.predicate
        run = predicate.run
        month_start = month_of(run.ended_at)
        month = month_label(month_start)
        latest = predicate.latest_run_list
        if (
            latest is not None
            and latest.period_start in held
            and latest.content_digest != run_list_content_digest(held[latest.period_start])
        ):
            found.problems.append(
                RunListProblem(
                    STATEMENT_NAMES_ANOTHER_RUN_LIST,
                    f"the run statement of run {run.id} names a run list for {month_label(latest.period_start)} "
                    "other than the one held",
                )
            )
        older = _older_than_the_cut(held, run, latest)
        if older is not None:
            found.problems.append(older)
        if month_start < first_month:
            found.problems.append(
                RunListProblem(
                    RUN_STATEMENT_BEFORE_THE_FIRST_RUN_LIST,
                    f"the run statement of run {run.id} ended at {run.ended_at}, before the organization's first run "
                    "list",
                )
            )
        if month_start not in held:
            continue
        listed = held[month_start].predicate
        if run.organization_id != listed.organization_id:
            found.problems.append(
                RunListProblem(
                    RUN_STATEMENT_OF_ANOTHER_ORGANIZATION,
                    f"the run statement of run {run.id} names another organization than the run list",
                )
            )
        if run.server != listed.server:
            found.problems.append(
                RunListProblem(
                    RUN_STATEMENT_OF_ANOTHER_SERVER,
                    f"the run statement of run {run.id} names another server than the run list",
                )
            )
        runs = listed_runs(held, month_start)
        if runs is None:
            continue
        entry = runs.get(run.id)
        if entry is None or entry.end is None:
            found.problems.append(
                RunListProblem(
                    RUN_STATEMENT_NOT_LISTED,
                    f"the run statement of run {run.id}, which ended at {run.ended_at}, is not listed with an end in "
                    f"the run list for {month}",
                )
            )
            continue
        subjects = {subject.name: f"sha256:{subject.digest.sha256}" for subject in held[month_start].subject}
        _statement_problems(verified, entry, entry.end, month, subjects.get(run.id), found)
    return found


def listed_record_problems(
    lists: Sequence[VerifiedRunList[Key]], records: Sequence[CAR], *, organization_id: str, server: str
) -> list[RunListProblem]:
    """Every way a record of ``records`` does not agree with the run lists ``lists`` of the organization
    ``organization_id`` and the server ``server``, a run list of another one being a problem that is never used: for a
    record of a run the server
    opened, each month a server time of one of its stages falls in (a stage's reference time that came from the server)
    whose run list is held and names runs must list the run, with the record's environment and production flag. A
    production flag the record holds as an unknown marker is not compared. A record of a run the tool opened is
    not checked."""
    held, problems = run_lists_by_month(lists, organization_id, server)
    for car in records:
        if car.run.opened_by != "server":
            continue
        times = [
            stage.reference_time.value
            for stage in car.stages.values()
            if stage.reference_time.source == REFERENCE_TIME_FROM_THE_SERVER
        ]
        for month_start in sorted({month_of(time) for time in times}):
            runs = listed_runs(held, month_start)
            if runs is None:
                continue
            month = month_label(month_start)
            entry = runs.get(car.run.id)
            if entry is None:
                problems.append(
                    RunListProblem(
                        RECORD_RUN_NOT_LISTED,
                        f"the record of unit {car.unit} places run {car.run.id} in {month}, and the run list for "
                        f"{month} does not list it",
                    )
                )
                continue
            environment = car.subject.environment
            production = environment.production if environment is not None else None
            if entry.environment != car.subject.environment_name or (
                isinstance(production, bool) and entry.production != production
            ):
                problems.append(
                    RunListProblem(
                        LISTED_RUN_DIFFERS_FROM_ITS_RECORD,
                        f"the run list for {month} lists run {car.run.id} with another environment or production flag "
                        "than its record",
                    )
                )
    return problems
