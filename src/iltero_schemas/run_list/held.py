"""The run lists a reader holds, by month, for the checks of ``statements`` and ``population``."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from iltero_schemas.models.common.run_list import ListedRun, RunListPredicate, RunListStatement, month_label
from iltero_schemas.run_list.reasons import RUN_LIST_OF_ANOTHER_ORGANIZATION, RUN_LIST_OF_ANOTHER_SERVER, RunListProblem
from iltero_schemas.run_list.verify import Key, VerifiedRunList

__all__ = ["foreign_list_problem", "listed_runs", "run_lists_by_month"]


def foreign_list_problem(predicate: RunListPredicate, organization_id: str, server: str) -> RunListProblem | None:
    """The problem when a run list is of another organization or server than ``organization_id`` and ``server``, the
    ones the run lists are checked for."""
    month = month_label(predicate.period_start)
    if predicate.organization_id != organization_id:
        return RunListProblem(
            RUN_LIST_OF_ANOTHER_ORGANIZATION,
            f"the run list for {month} is of another organization than the one the run lists are checked for",
        )
    if predicate.server != server:
        return RunListProblem(
            RUN_LIST_OF_ANOTHER_SERVER,
            f"the run list for {month} is of another server than the one the run lists are checked for",
        )
    return None


def run_lists_by_month(
    lists: Sequence[VerifiedRunList[Key]], organization_id: str, server: str
) -> tuple[dict[str, RunListStatement], list[RunListProblem]]:
    """The run list of each month, by the first instant of the month, of the organization ``organization_id`` and the
    server ``server``, the first given when more than one is; and a problem for each run list of another organization or
    server, which is never used. Two of one month with different content are a problem
    ``chain.run_list_chain_problems`` reports."""
    held: dict[str, RunListStatement] = {}
    problems: list[RunListProblem] = []
    for each in lists:
        predicate = each.statement.predicate
        problem = foreign_list_problem(predicate, organization_id, server)
        if problem is None:
            held.setdefault(predicate.period_start, each.statement)
        else:
            problems.append(problem)
    return held, problems


def listed_runs(held: Mapping[str, RunListStatement], period_start: str) -> dict[str, ListedRun] | None:
    """The runs the run list of the month ``period_start`` names, by run id; None when the reader holds no run list of
    that month or the month's run list names no runs because there were too many."""
    statement = held.get(period_start)
    if statement is None or statement.predicate.listing != "runs_listed":
        return None
    return {run.run_id: run for run in statement.predicate.runs}
