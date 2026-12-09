"""The difference of an independent approval from the starters a run statement signs: whose account it names, which
starter it names, and the approvals it does not compare."""

from __future__ import annotations

import copy
from typing import Any

import pytest

from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.statement.reasons import INDEPENDENT_APPROVAL_BY_THE_RUN_OR_ATTEMPT_STARTER as REASON
from tests.statements import DEPLOYED, Edit, compare_with_statement, record_of

APPROVER = "4420001"
ILTERO_USER_ID = "3f2a1b4c-5d6e-4f70-8a9b-1c2d3e4f5a6b"
RUN = "the run's starter"
ATTEMPT = "the starter of the attempt the approval is for"
MARKER = {"__unknown": True, "reason": "not_supplied_by_the_server"}
NOT_NAMED = ("named_nobody", "could_not_read", "account_of_another_kind")


def _named(account_id: str) -> dict[str, Any]:
    return {"outcome": "named", "account": {"provider": "github", "id": account_id, "account_kind": "user"}}


def _run_started_by(starter: dict[str, Any]) -> Edit:
    def edit(_subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        predicate["run"]["run_started_by"] = starter

    return edit


def _attempts_started_by(starter: dict[str, Any]) -> Edit:
    def edit(_subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        for stage in predicate["units"][0]["stages"]:
            stage["ci_job"]["attempt_started_by"] = starter

    return edit


def _both(*edits: Edit) -> Edit:
    def edit(subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        for each in edits:
            each(subjects, predicate)

    return edit


def _with_approvals(approvals: Any) -> CAR:
    """The deployed record with ``approvals`` in its pre-deploy stage, read without its integrity checks."""
    document = record_of(DEPLOYED)[0].model_dump(mode="json", by_alias=True)
    document["stages"]["pre_deploy"]["approvals"] = approvals
    return CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def _approvals() -> list[dict[str, Any]]:
    """The deployed record's approvals: a review in Iltero, and a CI deployment review bound to its apply job."""
    return copy.deepcopy(
        record_of(DEPLOYED)[0].model_dump(mode="json", by_alias=True)["stages"]["pre_deploy"]["approvals"]
    )


def _sentences(edit: Edit, car: CAR | None = None) -> list[str]:
    found = compare_with_statement(edit, DEPLOYED, car).differences
    return [difference.problem for difference in found if difference.reason == REASON]


def _review(**changes: Any) -> dict[str, Any]:
    return {**_approvals()[1], **changes}


def test_an_independent_approval_by_the_run_starter_differs() -> None:
    (sentence,) = _sentences(_run_started_by(_named(APPROVER)))
    assert sentence.endswith(f"names that account as {RUN}")
    assert "approval the pre_deploy stage keeps says its approver is independent" in sentence


def test_an_independent_approval_by_the_starter_of_the_attempt_it_is_bound_to_differs() -> None:
    (sentence,) = _sentences(_attempts_started_by(_named(APPROVER)))
    assert sentence.endswith(f"names that account as {ATTEMPT}")


def test_the_starter_of_an_attempt_named_by_a_stage_of_another_unit_is_compared() -> None:
    def another_unit(_subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        unit = copy.deepcopy(predicate["units"][0])
        unit.update(unit="other")
        for stage in unit["stages"]:
            stage.update(accepted_records=[], conflicting_uploads=[])
            stage["ci_job"].update(ci_run_attempt=2, attempt_started_by=_named(APPROVER))
        predicate["units"].insert(0, unit)
        predicate["run"]["units"] = sorted([*predicate["run"]["units"], "other"])
        predicate["gaps"]["stages_never_accepted"] = [
            {"unit": "other", "stage": stage} for stage in predicate["settings"]["expected_stages"]
        ] + predicate["gaps"]["stages_never_accepted"]
        predicate["run"]["latest_attempt_as_read"] = None
        predicate["run"].update(ending="closed", ending_reason="completed")

    car = _with_approvals([_approvals()[0], _review(bound_to={**_review()["bound_to"], "ci_run_attempt": 2})])
    (sentence,) = _sentences(another_unit, car)
    assert sentence.endswith(ATTEMPT)


def test_a_self_approval_the_policy_permits_does_not_differ() -> None:
    car = _with_approvals(
        [
            _approvals()[0],
            _review(independence="self_permitted_by_policy", policy_version="5e6f7a8b-9c0d-4e1f-8a2b-3c4d5e6f7a8b"),
        ]
    )
    assert _sentences(_both(_run_started_by(_named(APPROVER)), _attempts_started_by(_named(APPROVER))), car) == []


def test_an_approval_the_server_could_not_tell_from_the_starters_does_not_differ() -> None:
    car = _with_approvals([_approvals()[0], _review(independence="could_not_tell")])
    assert _sentences(_both(_run_started_by(_named(APPROVER)), _attempts_started_by(_named(APPROVER))), car) == []


def test_a_review_in_iltero_is_not_compared() -> None:
    actor = {"provider": "iltero_user_id", "id": ILTERO_USER_ID, "account_kind": "user"}
    in_iltero = {**_approvals()[0], "actor": actor}
    car = _with_approvals([in_iltero])
    assert _sentences(_both(_run_started_by(_named(APPROVER)), _attempts_started_by(_named(APPROVER))), car) == []


@pytest.mark.parametrize("outcome", NOT_NAMED)
def test_a_starter_the_server_did_not_name_is_compared_with_nothing(outcome: str) -> None:
    not_named = {"outcome": outcome}
    assert _sentences(_both(_run_started_by(not_named), _attempts_started_by(not_named))) == []
    (sentence,) = _sentences(_both(_run_started_by(not_named), _attempts_started_by(_named(APPROVER))))
    assert sentence.endswith(ATTEMPT)
    (sentence,) = _sentences(_both(_run_started_by(_named(APPROVER)), _attempts_started_by(not_named)))
    assert sentence.endswith(RUN)


def test_an_approval_bound_to_another_ci_run_is_compared_with_the_run_starter_only() -> None:
    elsewhere = {**_review()["bound_to"], "ci_run_id": "1111"}
    car = _with_approvals([_approvals()[0], _review(bound_to=elsewhere)])
    assert _sentences(_attempts_started_by(_named(APPROVER)), car) == []
    (sentence,) = _sentences(_run_started_by(_named(APPROVER)), car)
    assert sentence.endswith(RUN)


def test_a_stage_lists_one_difference_however_many_approvals_differ() -> None:
    car = _with_approvals([_approvals()[0], _review(id="approval-2"), _review(id="approval-3")])
    assert len(_sentences(_run_started_by(_named(APPROVER)), car)) == 1


def test_the_run_starter_is_named_before_the_attempt_starter_when_both_match() -> None:
    (sentence,) = _sentences(_both(_run_started_by(_named(APPROVER)), _attempts_started_by(_named(APPROVER))))
    assert sentence.endswith(RUN)


def test_a_stage_keeping_the_unknown_marker_in_place_of_its_approvals_is_not_compared() -> None:
    car = _with_approvals(MARKER)
    assert _sentences(_both(_run_started_by(_named(APPROVER)), _attempts_started_by(_named(APPROVER))), car) == []
