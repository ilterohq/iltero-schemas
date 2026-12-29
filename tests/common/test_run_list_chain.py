"""The run lists a reader holds agree with each other, month by month and run by run, or each disagreement is found."""

from __future__ import annotations

from typing import Any

from iltero_schemas.run_list import run_list_chain_problems
from iltero_schemas.run_list.reasons import RunListProblem
from tests.run_lists import (
    EDGE_ID,
    OTHER_DIGEST,
    SPANNING_ID,
    changed,
    compared,
    document,
    head,
    predicate,
    verified,
    without_run,
)

MONTHS = ("2026-08", "2026-09", "2026-10", "2026-11", "2026-12", "2027-01")
OTHER_ORGANIZATION = "d5c3b0f2-4a69-4e7b-8c11-2f9e6b3a0d57"


def _chain(*months: str) -> list[Any]:
    return [verified(document(month)) for month in months]


def _codes(problems: list[RunListProblem]) -> list[str]:
    return [problem.reason for problem in problems]


def _run(value: dict[str, Any], run_id: str) -> dict[str, Any]:
    return next(each for each in value["predicate"]["runs"] if each["run_id"] == run_id)


def test_the_sample_chain_agrees_with_itself() -> None:
    assert run_list_chain_problems(_chain(*MONTHS)) == []


def test_no_run_list_gives_no_problem() -> None:
    assert run_list_chain_problems([]) == []


def test_run_list_of_another_organization() -> None:
    other = verified(changed("2026-10", predicate(organization_id=OTHER_ORGANIZATION)))
    problems = run_list_chain_problems([*_chain("2026-08", "2026-09"), other])
    assert [(problem.reason, problem.problem) for problem in problems] == [
        (
            "run_list_of_another_organization",
            "the run list for 2026-10 is of another organization than the one the run lists are checked for",
        )
    ]


def test_run_list_of_another_server() -> None:
    other = verified(changed("2026-10", predicate(server="iltero.operator.example")), "dev-operator-signing-key")
    assert _codes(run_list_chain_problems([*_chain("2026-08", "2026-09"), other])) == ["run_list_of_another_server"]


def test_two_run_lists_for_one_month() -> None:
    other = verified(changed("2026-10", head(2500)))
    problems = run_list_chain_problems([*_chain("2026-09", "2026-10"), other])
    assert [(problem.reason, problem.problem) for problem in problems] == [
        ("two_run_lists_for_one_month", "two run lists for 2026-10 hold different content")
    ]


def test_the_same_run_list_given_twice_is_not_two() -> None:
    assert run_list_chain_problems(_chain("2026-09", "2026-10", "2026-10")) == []


def test_reissued_list_keeps_the_chain() -> None:
    original = document("2026-10")
    replaces = {
        "digest": verified(original).digest,
        "key_id": "dev-server-signing-key",
        "reason": "signing_key_revoked",
    }
    reissue = changed("2026-10", predicate(replaces=replaces, issued_at="2027-01-12T00:00:00Z"))
    assert run_list_chain_problems([verified(reissue, "dev-server-signing-key-successor")], [compared(original)]) == []


def test_reissued_run_list_differs() -> None:
    original = document("2026-10")
    replaces = {
        "digest": verified(original).digest,
        "key_id": "dev-server-signing-key",
        "reason": "signing_key_revoked",
    }
    reissue = changed("2026-10", predicate(replaces=replaces, issued_at="2027-01-12T00:00:00Z"), head(3500))
    problems = run_list_chain_problems([verified(reissue, "dev-server-signing-key-successor")], [compared(original)])
    assert [(problem.reason, problem.problem) for problem in problems] == [
        (
            "reissued_run_list_differs",
            "the run list for 2026-10 re-issued after its key was revoked does not hold what the run list it replaces "
            "held: the re-issued run list does not hold what the run list it replaces held",
        )
    ]


def test_a_re_issue_is_not_compared_with_a_run_list_it_does_not_replace() -> None:
    reissue = changed(
        "2026-10", predicate(replaces={"digest": OTHER_DIGEST, "key_id": "k", "reason": "signing_key_revoked"})
    )
    assert run_list_chain_problems([verified(reissue)], [compared(document("2026-10"))]) == []


def test_previous_run_list_differs() -> None:
    other_september = verified(changed("2026-09", head(2001)))
    problems = run_list_chain_problems([verified(document("2026-08")), other_september, verified(document("2026-10"))])
    assert [(problem.reason, problem.problem) for problem in problems] == [
        (
            "previous_run_list_differs",
            "the run list for 2026-10 names a previous run list that is not the run list held for 2026-09",
        )
    ]


def test_month_not_held() -> None:
    problems = run_list_chain_problems(_chain("2026-08", "2026-10"))
    assert [(problem.reason, problem.problem) for problem in problems] == [
        (
            "run_list_not_held",
            "no run list for 2026-09 is held, between the earliest and the latest run lists given",
        )
    ]


def test_a_month_held_only_as_a_revoked_list_is_not_held_and_the_problem_says_a_re_issue_may_exist() -> None:
    problems = run_list_chain_problems(_chain("2026-08", "2026-10"), [compared(document("2026-09"))])
    assert [problem.reason for problem in problems] == ["run_list_not_held"]
    assert "a re-issued run list may exist" in problems[0].problem


def test_chain_restarted() -> None:
    restarted = verified(changed("2026-09", predicate(first_period_start="2026-09-01T00:00:00Z", previous=None)))
    assert _codes(run_list_chain_problems([verified(document("2026-08")), restarted])) == ["chain_restarted"]


def test_ledger_head_goes_back() -> None:
    problems = run_list_chain_problems([verified(document("2026-09")), verified(changed("2026-10", head(1500)))])
    assert [(problem.reason, problem.problem) for problem in problems] == [
        (
            "ledger_head_goes_back",
            "the run list for 2026-10 names an evidence ledger head with a lower sequence than the run list for "
            "2026-09",
        )
    ]


def test_ledger_head_differs() -> None:
    other = verified(changed("2026-10", head(2000, "0" * 64)))
    problems = run_list_chain_problems([verified(document("2026-09")), other])
    assert [(problem.reason, problem.problem) for problem in problems] == [
        (
            "ledger_head_differs",
            "the run lists for 2026-09 and 2026-10 name the same evidence ledger sequence with different keyed hashes",
        )
    ]


def test_open_run_not_in_next_list() -> None:
    september = verified(changed("2026-09", without_run(EDGE_ID)))
    problems = run_list_chain_problems([verified(document("2026-08")), september])
    assert [(problem.reason, problem.problem) for problem in problems] == [
        (
            "open_run_not_in_next_list",
            f"run {EDGE_ID} was open at the end of 2026-08, and the run list for 2026-09 does not list it",
        )
    ]


def test_run_not_in_previous_list() -> None:
    august = verified(changed("2026-08", without_run(EDGE_ID)))
    problems = run_list_chain_problems([august, verified(document("2026-09"))])
    assert "run_not_in_previous_list" in _codes(problems)
    assert any(
        problem.problem
        == f"run {EDGE_ID} opened before 2026-09, and the run list for 2026-08 does not list it as open at its end"
        for problem in problems
    )


def test_a_run_listed_ended_in_the_month_before_is_not_open_at_its_end() -> None:
    september = changed("2026-09")
    _run(september, SPANNING_ID)["opened_at"] = "2026-08-25T12:00:00Z"
    ended = changed("2026-08")
    _run(ended, SPANNING_ID)["end"] = {
        "ended_at": "2026-08-28T00:00:00Z",
        "ending": "closed",
        "ending_reason": "completed",
        "statement_content_digest": None,
        "no_statement_reason": "signing_failed",
    }
    assert "run_not_in_previous_list" in _codes(run_list_chain_problems([verified(ended), verified(september)]))


def test_listed_run_differs() -> None:
    september = changed("2026-09")
    _run(september, SPANNING_ID)["production"] = False
    problems = run_list_chain_problems([verified(document("2026-08")), verified(september)])
    assert [(problem.reason, problem.problem) for problem in problems] == [
        (
            "listed_run_differs",
            f"run {SPANNING_ID} is listed with another activity, environment, production flag or opening time in the "
            "run list for 2026-09 than for 2026-08",
        )
    ]


def test_run_spanning_three_lists_holds() -> None:
    held = _chain("2026-08", "2026-09", "2026-10")
    runs = [[each.run_id for each in item.statement.predicate.runs] for item in held]
    assert all(SPANNING_ID in listed for listed in runs)
    assert run_list_chain_problems(held) == []


def test_carry_over_across_too_many_runs_month() -> None:
    assert run_list_chain_problems(_chain("2026-10", "2026-11", "2026-12")) == []
    over_id = "ac61df95-a0c7-4deb-b548-e61c27d93a60"
    without_it = verified(changed("2026-10", without_run(over_id)))
    problems = run_list_chain_problems([without_it, *_chain("2026-11", "2026-12")])
    assert (
        "run_not_in_previous_list",
        f"run {over_id} opened before 2026-11, and the run list for 2026-10 does not list it as open at its end",
    ) in [(problem.reason, problem.problem) for problem in problems]


def test_nothing_else_is_compared_across_a_month_with_too_many_runs() -> None:
    # A run open at the end of 2026-10 need not be listed in 2026-12: it may have ended in 2026-11.
    december = verified(changed("2026-12", without_run("ac61df95-a0c7-4deb-b548-e61c27d93a60")))
    assert run_list_chain_problems([verified(document("2026-10")), verified(document("2026-11")), december]) == []
