"""Whether the run lists a reader holds agree with each other: one organization and server, one run list for each month,
every month between the earliest and the latest held, each run list naming the one before it by its content digest, the
evidence ledger heads never going back or contradicting each other, and the runs a month shows open or opened before it
listed in the months next to it.

``run_list_chain_problems`` finds them. A run list whose key is revoked may be given beside the run list that re-issues
it (``compared``), only to check that the re-issue kept what it replaced; a month held only that way is not held. A
month whose run list names no runs, because there were too many (``too_many_runs_to_list``), is held, and no run is
compared across it but one: a run that the run list of the month after it shows opened before it started was open at the
end of the month before it. A problem does not stop the check of the others.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from iltero_schemas.models.common.fields import nanoseconds_between
from iltero_schemas.models.common.run_list import (
    ListedRun,
    RunListStatement,
    month_before,
    month_label,
    next_month_start,
)
from iltero_schemas.run_list.payload import run_list_content_digest
from iltero_schemas.run_list.reasons import (
    CHAIN_RESTARTED,
    LEDGER_HEAD_DIFFERS,
    LEDGER_HEAD_GOES_BACK,
    LISTED_RUN_DIFFERS,
    OPEN_RUN_NOT_IN_NEXT_LIST,
    PREVIOUS_RUN_LIST_DIFFERS,
    REISSUED_RUN_LIST_DIFFERS,
    RUN_LIST_NOT_HELD,
    RUN_LIST_OF_ANOTHER_ORGANIZATION,
    RUN_LIST_OF_ANOTHER_SERVER,
    RUN_NOT_IN_PREVIOUS_LIST,
    TWO_RUN_LISTS_FOR_ONE_MONTH,
    RunListProblem,
)
from iltero_schemas.run_list.reissue import reissue_differences_between
from iltero_schemas.run_list.verify import ComparedRunList, Key, VerifiedRunList

__all__ = ["run_list_chain_problems"]


def _one_per_month(
    lists: Sequence[VerifiedRunList[Key]], problems: list[RunListProblem]
) -> dict[str, RunListStatement]:
    """The run lists of the first run list's organization and server, one for each month: the first given, a second of
    other content being a problem."""
    first = lists[0].statement.predicate
    by_month: dict[str, RunListStatement] = {}
    two: set[str] = set()
    for held in lists:
        predicate = held.statement.predicate
        month = month_label(predicate.period_start)
        if predicate.organization_id != first.organization_id:
            problems.append(
                RunListProblem(
                    RUN_LIST_OF_ANOTHER_ORGANIZATION,
                    f"the run list for {month} is of another organization than the one the run lists are checked for",
                )
            )
        elif predicate.server != first.server:
            problems.append(
                RunListProblem(
                    RUN_LIST_OF_ANOTHER_SERVER,
                    f"the run list for {month} is of another server than the one the run lists are checked for",
                )
            )
        elif predicate.period_start not in by_month:
            by_month[predicate.period_start] = held.statement
        elif (
            run_list_content_digest(by_month[predicate.period_start]) != run_list_content_digest(held.statement)
            and month not in two
        ):
            two.add(month)
            problems.append(
                RunListProblem(TWO_RUN_LISTS_FOR_ONE_MONTH, f"two run lists for {month} hold different content")
            )
    return by_month


def _reissue_problems(
    lists: Sequence[VerifiedRunList[Key]], compared: Sequence[ComparedRunList[Key]]
) -> list[RunListProblem]:
    """Each way a re-issued run list differs from the run list it replaces, where the reader holds that run list."""
    replaced = {each.digest: each for each in compared}
    problems = []
    for held in lists:
        replaces = held.statement.predicate.replaces
        if replaces is None or replaces.digest not in replaced:
            continue
        before = replaced[replaces.digest]
        month = month_label(held.statement.predicate.period_start)
        problems += [
            RunListProblem(
                REISSUED_RUN_LIST_DIFFERS,
                f"the run list for {month} re-issued after its key was revoked does not hold what the run list it "
                f"replaces held: {difference.problem}",
            )
            for difference in reissue_differences_between(
                before.statement, before.digest, before.key.key_id, held.statement
            )
        ]
    return problems


def _previous_problems(by_month: Mapping[str, RunListStatement]) -> list[RunListProblem]:
    problems = []
    for month, statement in sorted(by_month.items()):
        previous = statement.predicate.previous
        if previous is not None and previous.period_start in by_month:
            if previous.content_digest != run_list_content_digest(by_month[previous.period_start]):
                problems.append(
                    RunListProblem(
                        PREVIOUS_RUN_LIST_DIFFERS,
                        f"the run list for {month_label(month)} names a previous run list that is not the run list "
                        f"held for {month_label(previous.period_start)}",
                    )
                )
    return problems


def _gap_problems(by_month: Mapping[str, RunListStatement], compared_months: frozenset[str]) -> list[RunListProblem]:
    problems = []
    month, latest = min(by_month), max(by_month)
    while month < latest:
        month = next_month_start(month)
        if month not in by_month:
            reissue_note = (
                "; the run list given for it is signed with a revoked key, so a re-issued run list may exist"
                if month in compared_months
                else ""
            )
            problems.append(
                RunListProblem(
                    RUN_LIST_NOT_HELD,
                    f"no run list for {month_label(month)} is held, between the earliest and the latest run lists "
                    f"given{reissue_note}",
                )
            )
    return problems


def _first_month_problems(by_month: Mapping[str, RunListStatement]) -> list[RunListProblem]:
    if len({statement.predicate.first_period_start for statement in by_month.values()}) > 1:
        return [
            RunListProblem(
                CHAIN_RESTARTED,
                "the run lists given name different first months, or more than one names no previous run list",
            )
        ]
    return []


def _ledger_problems(by_month: Mapping[str, RunListStatement]) -> list[RunListProblem]:
    problems = []
    highest: tuple[int, str] | None = None
    seen: dict[int, tuple[str, str]] = {}
    for month, statement in sorted(by_month.items()):
        head = statement.predicate.ledger_head
        if highest is not None and head.sequence < highest[0]:
            problems.append(
                RunListProblem(
                    LEDGER_HEAD_GOES_BACK,
                    f"the run list for {month_label(month)} names an evidence ledger head with a lower sequence than "
                    f"the run list for {month_label(highest[1])}",
                )
            )
        if head.sequence in seen and seen[head.sequence][0] != head.keyed_hash:
            problems.append(
                RunListProblem(
                    LEDGER_HEAD_DIFFERS,
                    f"the run lists for {month_label(seen[head.sequence][1])} and {month_label(month)} name the same "
                    "evidence ledger sequence with different keyed hashes",
                )
            )
        seen.setdefault(head.sequence, (head.keyed_hash, month))
        if highest is None or head.sequence > highest[0]:
            highest = (head.sequence, month)
    return problems


def _opened_before(run: ListedRun, period_start: str) -> bool:
    return nanoseconds_between(run.opened_at, period_start) > 0


def _must_be_open_before(runs: Sequence[ListedRun], before: str, earlier: Sequence[ListedRun]) -> list[RunListProblem]:
    """The runs of ``runs`` opened before the month ``before`` started, which ``earlier``, the run list of the month
    before it, must list as open at its end."""
    open_at_the_end = {run.run_id for run in earlier if run.end is None}
    return [
        RunListProblem(
            RUN_NOT_IN_PREVIOUS_LIST,
            f"run {run.run_id} opened before {month_label(before)}, and the run list for "
            f"{month_label(month_before(before))} does not list it as open at its end",
        )
        for run in runs
        if _opened_before(run, before) and run.run_id not in open_at_the_end
    ]


def _carry_over_problems(by_month: Mapping[str, RunListStatement]) -> list[RunListProblem]:
    problems: list[RunListProblem] = []
    for month, statement in sorted(by_month.items()):
        later = next_month_start(month)
        after = by_month.get(later)
        predicate = statement.predicate
        if predicate.listing == "runs_listed" and after is not None and after.predicate.listing == "runs_listed":
            listed_later = {run.run_id for run in after.predicate.runs}
            problems += [
                RunListProblem(
                    OPEN_RUN_NOT_IN_NEXT_LIST,
                    f"run {run.run_id} was open at the end of {month_label(month)}, and the run list for "
                    f"{month_label(later)} does not list it",
                )
                for run in predicate.runs
                if run.end is None and run.run_id not in listed_later
            ]
            problems += _must_be_open_before(after.predicate.runs, later, predicate.runs)
        elif predicate.listing == "too_many_runs_to_list" and after is not None:
            # No run of the month is known, but a run the month after it shows opened before it started was open
            # at the end of the month before.
            before = by_month.get(month_before(month))
            if (
                before is not None
                and before.predicate.listing == "runs_listed"
                and after.predicate.listing == "runs_listed"
            ):
                problems += _must_be_open_before(after.predicate.runs, month, before.predicate.runs)
    return problems


def _listed_run_problems(by_month: Mapping[str, RunListStatement]) -> list[RunListProblem]:
    problems = []
    first: dict[str, tuple[str, ListedRun]] = {}
    for month, statement in sorted(by_month.items()):
        for run in statement.predicate.runs:
            earlier_month, earlier = first.setdefault(run.run_id, (month, run))
            if earlier is not run and (
                (run.activity, run.environment, run.production)
                != (earlier.activity, earlier.environment, earlier.production)
                or nanoseconds_between(earlier.opened_at, run.opened_at) != 0
            ):
                problems.append(
                    RunListProblem(
                        LISTED_RUN_DIFFERS,
                        f"run {run.run_id} is listed with another activity, environment, production flag or opening "
                        f"time in the run list for {month_label(month)} than for {month_label(earlier_month)}",
                    )
                )
    return problems


def run_list_chain_problems(
    lists: Sequence[VerifiedRunList[Key]], compared: Sequence[ComparedRunList[Key]] = ()
) -> list[RunListProblem]:
    """Every way the verified run lists ``lists`` do not agree with each other, in this order: lists of another
    organization or server than the first one's and two lists of one month with different content; how each re-issued
    list differs from the run list it replaces when the reader holds that one in ``compared``; a previous run list that
    differs from the one held; months not held between the earliest and the latest; a first month that differs;
    evidence ledger heads that go back or contradict each other; runs open at a month's end or opened before it that the
    neighbouring month does not list; and a run listed with other values in two months. Empty for no list or a list that
    agrees with the others.

    A check needs the run lists of the months it compares: a month not held is the one problem it gives, not one for
    each check.
    """
    if not lists:
        return []
    problems: list[RunListProblem] = []
    by_month = _one_per_month(lists, problems)
    held_months = frozenset(by_month)
    compared_months = frozenset(each.statement.predicate.period_start for each in compared) - held_months
    return [
        *problems,
        *_reissue_problems(lists, compared),
        *_previous_problems(by_month),
        *_gap_problems(by_month, compared_months),
        *_first_month_problems(by_month),
        *_ledger_problems(by_month),
        *_carry_over_problems(by_month),
        *_listed_run_problems(by_month),
    ]
