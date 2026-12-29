"""The policy results a server decides again are compared with the record's, in four values, event by event."""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from dataclasses import replace
from typing import Any, cast

import pytest

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.evaluation_batches import decided_again_order
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.policy_result_differences import (
    FIELDS,
    NOT_AN_ANSWER,
    NOT_DECIDED_AGAIN,
    ONE_OUTCOME_FOR_EACH,
    PROCESS_FAILURE_REASONS,
    PolicyResultDifference,
    group_result_differences,
    policy_result_differences,
    stated_process_failures,
)
from iltero_schemas.models.common.verdicts import evaluator_did_not_decide_counts, stage_verdicts
from iltero_schemas.opa.output import EvaluatorFailure, PolicyAnswer, PolicyStatus
from tests.conftest import VECTORS

POST_VERIFY: dict[str, Any] = json.loads((VECTORS / "records" / "iac" / "tracked_run_post_verify.json").read_bytes())
FIRST = 1
Outcome = PolicyAnswer | EvaluatorFailure


def _record(document: dict[str, Any]) -> CAR:
    return CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def _outcome(event: AssuranceEvent) -> Outcome:
    """What a server gets that the record's own evaluation states."""
    evaluation = event.evaluation
    if evaluation.status == "error":
        return EvaluatorFailure(evaluation.status_reason, None)  # type: ignore[arg-type]
    subject = {"kind": event.subject.kind, "key": event.subject.key}
    return PolicyAnswer(
        subject, cast(PolicyStatus, evaluation.status), evaluation.policy_reason or "", evaluation.observations or {}
    )


def _server_outcomes(car: CAR) -> list[Outcome]:
    return [_outcome(car.events_if_listed[index]) for index in decided_again_order(car)]


def _with_evaluation(**changes: Any) -> CAR:
    document = copy.deepcopy(POST_VERIFY)
    document["events"][FIRST]["evaluation"].update(changes)
    return _record(document)


def _changed(outcome: Outcome, **changes: Any) -> Outcome:
    """The answer with the values given changed."""
    assert isinstance(outcome, PolicyAnswer)
    return replace(outcome, **changes)


def _differences(car: CAR, edit: Callable[[list[Outcome]], None]) -> list[PolicyResultDifference]:
    outcomes = _server_outcomes(car)
    edit(outcomes)
    return policy_result_differences(car, outcomes)


def test_same_outcomes_give_no_difference() -> None:
    car = _record(POST_VERIFY)
    assert policy_result_differences(car, _server_outcomes(car)) == []


def test_a_different_status_is_a_difference() -> None:
    car = _record(POST_VERIFY)
    found = _differences(car, lambda outcomes: outcomes.__setitem__(0, _changed(outcomes[0], status="fail")))
    assert [(each.event_index, each.field) for each in found] == [(FIRST, "status"), (FIRST, "status_reason")]


def test_a_different_status_reason_alone_is_a_difference() -> None:
    car = _record(POST_VERIFY)
    event = car.events_if_listed[FIRST]
    assert (event.evaluation.status, event.evaluation.status_reason) == ("unknown", "not_supplied_by_the_server")
    unknown = {"unknown": {"reason": "path_missing", "path": "a"}}
    found = _differences(car, lambda outcomes: outcomes.__setitem__(0, _changed(outcomes[0], observations=unknown)))
    assert {each.field for each in found} == {"status_reason", "observations"}


def test_a_different_policy_reason_alone_is_a_difference() -> None:
    car = _record(POST_VERIFY)
    found = _differences(car, lambda outcomes: outcomes.__setitem__(0, _changed(outcomes[0], policy_reason="other")))
    assert [(each.event_index, each.field) for each in found] == [(FIRST, "policy_reason")]


def test_different_observations_alone_are_a_difference() -> None:
    car = _record(POST_VERIFY)
    answer = _server_outcomes(car)[0]
    assert isinstance(answer, PolicyAnswer)
    more = {**answer.observations, "extra": 1}
    found = _differences(car, lambda outcomes: outcomes.__setitem__(0, _changed(outcomes[0], observations=more)))
    assert [(each.event_index, each.field) for each in found] == [(FIRST, "observations")]


def test_observations_compare_by_canonical_bytes() -> None:
    car = _with_evaluation(status="pass", status_reason=None, observations={"flag": True})
    answer = _server_outcomes(car)[0]
    assert isinstance(answer, PolicyAnswer) and answer.observations == {"flag": True}
    found = _differences(car, lambda outcomes: outcomes.__setitem__(0, _changed(outcomes[0], observations={"flag": 1})))
    assert [(each.event_index, each.field) for each in found] == [(FIRST, "observations")]


def test_a_failure_the_record_does_not_state_is_a_difference_in_status_and_reason() -> None:
    car = _record(POST_VERIFY)
    overflow = EvaluatorFailure("output_overflow", "words")
    found = _differences(car, lambda outcomes: outcomes.__setitem__(0, overflow))
    assert {(each.event_index, each.field) for each in found} == {
        (FIRST, "status"),
        (FIRST, "status_reason"),
        (FIRST, "policy_reason"),
        (FIRST, "observations"),
    }
    assert [each.field for each in found] == list(FIELDS)


def _error_record(reason: str) -> CAR:
    """The record with its first decided-again evaluation stated as an error; a lack of memory is stated by a record
    that ran under a memory limit."""
    document = copy.deepcopy(POST_VERIFY)
    document["events"][FIRST]["evaluation"].update(
        status="error", status_reason=reason, policy_reason=None, observations=None
    )
    if reason == "evaluator_memory_limit":
        for event in document["events"]:
            evaluator = event["provenance"]["evaluator"]
            if evaluator is not None and evaluator["engine"] == "opa":
                evaluator["limits"]["memory_limit"].update(enforced=True, kind="rlimit_data")
    return _record(document)


def _given(reason: str, outcome: Outcome) -> list[PolicyResultDifference]:
    """The differences when the record states its first evaluation decided again as an error for ``reason``, and the
    server got ``outcome`` for it and the record's own answer for every other."""
    outcomes = _server_outcomes(_record(POST_VERIFY))
    outcomes[0] = outcome
    return policy_result_differences(_error_record(reason), outcomes)


def _answer(status: str) -> Outcome:
    """A valid answer of ``status`` about the subject of that evaluation."""
    observations = {"unknown": {"path": "a", "reason": "path_missing"}} if status == "unknown" else {}
    return _changed(_server_outcomes(_record(POST_VERIFY))[0], status=status, observations=observations)


@pytest.mark.parametrize("reason", sorted(PROCESS_FAILURE_REASONS))
@pytest.mark.parametrize("status", ["pass", "not_applicable"])
def test_a_stated_process_failure_is_accepted_when_the_server_got_pass_or_not_applicable(
    reason: str, status: str
) -> None:
    assert _given(reason, _answer(status)) == []


@pytest.mark.parametrize("reason", sorted(PROCESS_FAILURE_REASONS))
@pytest.mark.parametrize("status", ["fail", "unknown"])
def test_a_stated_process_failure_differs_from_a_server_fail_or_unknown(reason: str, status: str) -> None:
    assert [each.field for each in _given(reason, _answer(status))] == list(FIELDS)


@pytest.mark.parametrize("stated", sorted(PROCESS_FAILURE_REASONS))
@pytest.mark.parametrize("got", sorted(PROCESS_FAILURE_REASONS))
def test_a_failure_of_the_servers_own_process_is_never_compared(stated: str, got: str) -> None:
    failed = EvaluatorFailure(cast(Any, got), None)
    with pytest.raises(ValueError, match=NOT_AN_ANSWER):
        _given(stated, failed)
    with pytest.raises(ValueError, match=NOT_AN_ANSWER):
        _differences(_record(POST_VERIFY), lambda outcomes: outcomes.__setitem__(0, failed))


@pytest.mark.parametrize("reason", ["policy_evaluation_error", "output_overflow", "output_contract_violation"])
def test_a_stated_failure_of_the_policy_is_matched_only_by_the_same_failure(reason: str) -> None:
    assert _given(reason, _answer("pass")) != []
    assert _given(reason, EvaluatorFailure(cast(Any, reason), None)) == []


@pytest.mark.parametrize("subject", [None, {"kind": "change", "key": "sha256:" + "f" * 64}])
def test_a_server_pass_about_another_subject_or_none_does_not_stand_for_a_stated_process_failure(
    subject: dict[str, str] | None,
) -> None:
    assert [each.field for each in _given("evaluator_crash", _changed(_answer("pass"), subject=subject))] == [
        "status_reason"
    ]


def test_the_stated_process_failures_are_counted_among_the_evaluations_decided_again() -> None:
    assert stated_process_failures(_record(POST_VERIFY)) == 0
    assert stated_process_failures(_error_record("evaluator_crash")) == 1
    assert stated_process_failures(_error_record("output_overflow")) == 0


def test_one_group_is_compared_with_one_outcome_for_each_of_its_evaluations() -> None:
    car = _record(POST_VERIFY)
    order = decided_again_order(car)
    outcomes = _server_outcomes(car)
    assert group_result_differences(car, order[2:4], outcomes[2:4]) == []
    changed = [outcomes[2], _changed(outcomes[3], policy_reason="other")]
    assert group_result_differences(car, order[2:4], changed) == [PolicyResultDifference(order[3], "policy_reason")]
    assert group_result_differences(car, [], []) == []


def test_a_group_with_another_number_of_outcomes_or_an_evaluation_not_decided_again_is_refused() -> None:
    car = _record(POST_VERIFY)
    outcomes = _server_outcomes(car)
    with pytest.raises(ValueError, match=ONE_OUTCOME_FOR_EACH):
        group_result_differences(car, decided_again_order(car)[:2], outcomes[:1])
    assert 0 not in decided_again_order(car)
    for index in (0, -1, len(car.events_if_listed)):
        with pytest.raises(ValueError, match=NOT_DECIDED_AGAIN):
            group_result_differences(car, [index], outcomes[:1])
    with pytest.raises(ValueError, match=NOT_DECIDED_AGAIN):
        group_result_differences(car, [1, 1], outcomes[:2])


def test_a_missing_or_extra_outcome_is_refused() -> None:
    car = _record(POST_VERIFY)
    outcomes = _server_outcomes(car)
    for given in (outcomes[:-1], [*outcomes, outcomes[0]], []):
        with pytest.raises(ValueError, match="one outcome for each evaluation it decides again"):
            policy_result_differences(car, given)


def test_an_answer_about_another_subject_is_an_output_contract_violation() -> None:
    car = _record(POST_VERIFY)
    first = _server_outcomes(car)[0]
    assert isinstance(first, PolicyAnswer)
    other = PolicyAnswer({"kind": "change", "key": "sha256:" + "f" * 64}, first.status, first.policy_reason, {})
    found = _differences(car, lambda outcomes: outcomes.__setitem__(0, other))
    assert {each.field for each in found} >= {"status", "status_reason"}


def test_one_stage_is_compared_with_one_outcome_for_each_of_its_evaluations() -> None:
    car = _record(POST_VERIFY)
    order = decided_again_order(car)
    of_the_stage = decided_again_order(car, stage=Stage.POST_DEPLOY)
    outcomes = [outcome for index, outcome in zip(order, _server_outcomes(car), strict=True) if index in of_the_stage]
    assert 0 < len(outcomes) < len(order)
    assert policy_result_differences(car, outcomes, stage=Stage.POST_DEPLOY) == []
    outcomes[-1] = _changed(outcomes[-1], policy_reason="other")
    found = policy_result_differences(car, outcomes, stage=Stage.POST_DEPLOY)
    assert found == [PolicyResultDifference(of_the_stage[-1], "policy_reason")]


def test_the_outcomes_of_every_stage_are_refused_for_one_stage() -> None:
    car = _record(POST_VERIFY)
    with pytest.raises(ValueError, match="one outcome for each evaluation"):
        policy_result_differences(car, _server_outcomes(car), stage=Stage.POST_DEPLOY)


def test_a_stage_given_as_text_is_the_stage_it_names_and_another_name_is_refused() -> None:
    car = _record(POST_VERIFY)
    with pytest.raises(ValueError, match="one outcome for each evaluation"):
        policy_result_differences(car, [], stage=cast(Stage, "post_deploy"))
    with pytest.raises(ValueError, match="not a valid Stage"):
        policy_result_differences(car, [], stage=cast(Stage, "no_stage"))


def test_a_crash_stated_beside_a_scanners_pass_keeps_the_verdict_and_is_counted_as_a_gap() -> None:
    document = json.loads(
        (VECTORS / "records" / "iac" / "tracked_run_scanned_with_the_served_mapping.json").read_bytes()
    )
    scanner, policy = document["events"][1:3]
    assert (scanner["assertion"], scanner["subject"]) == (policy["assertion"], policy["subject"])
    assert (scanner["evaluation"]["status"], policy["evaluation"]["status"]) == ("pass", "pass")
    before = [AssuranceEvent.model_validate(each) for each in (scanner, policy)]
    policy["evaluation"].update(status="error", status_reason="evaluator_crash", policy_reason=None, observations=None)
    after = [AssuranceEvent.model_validate(each) for each in (scanner, policy)]
    assert _verdicts(before) == _verdicts(after) == ["pass"]
    assert evaluator_did_not_decide_counts(before, scanner_requirements=()) == {}
    assert evaluator_did_not_decide_counts(after, scanner_requirements=()) == {("opa", "evaluator_crash"): 1}
    assert _verdicts(after[1:]) == ["error"]


def _verdicts(events: list[AssuranceEvent]) -> list[str]:
    return [verdict.status for verdict in stage_verdicts(events, scanner_requirements=()).values()]
