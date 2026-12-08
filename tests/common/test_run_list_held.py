"""The run lists a reader holds are one for each month, of the organization and server they are checked for."""

from __future__ import annotations

from iltero_schemas.run_list.held import foreign_list_problem, listed_runs, run_lists_by_month
from tests.run_lists import changed, document, head, predicate, statement, verified

ORGANIZATION = "c4b2a9e1-3f58-4d6a-b7c0-1e8d5a2f9c46"
OTHER_ORGANIZATION = "d5c3b0f2-4a69-4e7b-8c11-2f9e6b3a0d57"
SERVER = "development"
SEPTEMBER = "2026-09-01T00:00:00Z"
OCTOBER = "2026-10-01T00:00:00Z"


def test_a_run_list_of_the_organization_and_server_is_held_by_its_month() -> None:
    held, problems = run_lists_by_month(
        [verified(document("2026-09")), verified(document("2026-10"))], ORGANIZATION, SERVER
    )
    assert (sorted(held), problems) == ([SEPTEMBER, OCTOBER], [])


def test_the_first_of_two_run_lists_of_one_month_is_the_one_held() -> None:
    first, second = verified(document("2026-10")), verified(changed("2026-10", head(2500)))
    held, _ = run_lists_by_month([first, second], ORGANIZATION, SERVER)
    assert held[OCTOBER] == first.statement


def test_a_run_list_of_another_organization_or_server_is_a_problem_and_is_not_held() -> None:
    other = verified(changed("2026-09", predicate(organization_id=OTHER_ORGANIZATION)))
    foreign = verified(changed("2026-10", predicate(server="iltero.operator.example")))
    held, problems = run_lists_by_month([other, foreign], ORGANIZATION, SERVER)
    assert held == {}
    assert [(each.reason, each.problem) for each in problems] == [
        (
            "run_list_of_another_organization",
            "the run list for 2026-09 is of another organization than the one the run lists are checked for",
        ),
        (
            "run_list_of_another_server",
            "the run list for 2026-10 is of another server than the one the run lists are checked for",
        ),
    ]


def test_no_run_list_is_no_problem() -> None:
    assert run_lists_by_month([], ORGANIZATION, SERVER) == ({}, [])


def test_a_run_list_of_the_organization_and_server_checked_for_is_no_problem() -> None:
    assert foreign_list_problem(statement(document("2026-10")).predicate, ORGANIZATION, SERVER) is None


def test_the_organization_is_found_before_the_server() -> None:
    both = statement(changed("2026-10", predicate(organization_id=OTHER_ORGANIZATION, server="x.example"))).predicate
    problem = foreign_list_problem(both, ORGANIZATION, SERVER)
    assert problem is not None and problem.reason == "run_list_of_another_organization"


def test_the_runs_of_a_month_are_found_by_run_id_and_a_month_without_runs_named_gives_none() -> None:
    held, _ = run_lists_by_month([verified(document("2026-10")), verified(document("2026-11"))], ORGANIZATION, SERVER)
    runs = listed_runs(held, OCTOBER)
    assert runs is not None and "0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43" in runs
    assert listed_runs(held, "2026-11-01T00:00:00Z") is None
    assert listed_runs(held, "2026-12-01T00:00:00Z") is None
