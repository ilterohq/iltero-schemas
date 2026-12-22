"""The policy results a server decides again are compared with the record's, in four values, event by event."""

from __future__ import annotations

import copy
import json
from collections.abc import Callable, Mapping
from dataclasses import replace
from typing import Any, cast

import pytest

from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.evaluation_batches import decided_again_order
from iltero_schemas.models.common.event import AssuranceEvent, EvaluationLimits
from iltero_schemas.models.common.policy_result_differences import (
    FIELDS,
    PolicyResultDifference,
    ServerOutcome,
    beyond_the_limits_of,
    policy_result_differences,
)
from iltero_schemas.opa.output import EvaluatorFailure, PolicyAnswer, PolicyStatus
from tests.conftest import VECTORS

POST_VERIFY: dict[str, Any] = json.loads((VECTORS / "records" / "iac" / "tracked_run_post_verify.json").read_bytes())
FIRST = 1


def _record(document: dict[str, Any]) -> CAR:
    return CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def _outcome(event: AssuranceEvent) -> ServerOutcome:
    """What a server gets that the record's own evaluation states."""
    evaluation = event.evaluation
    if evaluation.status == "error":
        return ServerOutcome(EvaluatorFailure(evaluation.status_reason, None), False)  # type: ignore[arg-type]
    subject = {"kind": event.subject.kind, "key": event.subject.key}
    answer = PolicyAnswer(
        subject, cast(PolicyStatus, evaluation.status), evaluation.policy_reason or "", evaluation.observations or {}
    )
    return ServerOutcome(answer, False)


def _server_outcomes(car: CAR) -> list[ServerOutcome]:
    return [_outcome(car.events_if_listed[index]) for index in decided_again_order(car)]


def _with_evaluation(**changes: Any) -> CAR:
    document = copy.deepcopy(POST_VERIFY)
    document["events"][FIRST]["evaluation"].update(changes)
    return _record(document)


def _changed(
    outcome: ServerOutcome,
    *,
    status: PolicyStatus | None = None,
    policy_reason: str | None = None,
    observations: Mapping[str, Any] | None = None,
) -> ServerOutcome:
    """The outcome with the value given changed."""
    answer = outcome.outcome
    assert isinstance(answer, PolicyAnswer)
    return ServerOutcome(
        PolicyAnswer(
            answer.subject,
            answer.status if status is None else status,
            answer.policy_reason if policy_reason is None else policy_reason,
            answer.observations if observations is None else observations,
        ),
        outcome.beyond_runner_limits,
    )


def _differences(car: CAR, edit: Callable[[list[ServerOutcome]], None]) -> list[PolicyResultDifference]:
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
    answer = _server_outcomes(car)[0].outcome
    assert isinstance(answer, PolicyAnswer)
    more = {**answer.observations, "extra": 1}
    found = _differences(car, lambda outcomes: outcomes.__setitem__(0, _changed(outcomes[0], observations=more)))
    assert [(each.event_index, each.field) for each in found] == [(FIRST, "observations")]


def test_observations_compare_by_canonical_bytes() -> None:
    car = _with_evaluation(status="pass", status_reason=None, observations={"flag": True})
    answer = _server_outcomes(car)[0].outcome
    assert isinstance(answer, PolicyAnswer) and answer.observations == {"flag": True}
    found = _differences(car, lambda outcomes: outcomes.__setitem__(0, _changed(outcomes[0], observations={"flag": 1})))
    assert [(each.event_index, each.field) for each in found] == [(FIRST, "observations")]


def test_a_failure_the_record_does_not_state_is_a_difference_in_status_and_reason() -> None:
    car = _record(POST_VERIFY)
    crashed = ServerOutcome(EvaluatorFailure("evaluator_crash", "words"), False)
    found = _differences(car, lambda outcomes: outcomes.__setitem__(0, crashed))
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


def _runner_failed_and_server_answered(
    reason: str, *, beyond: bool, status: str = "pass"
) -> list[PolicyResultDifference]:
    car = _error_record(reason)
    given = _server_outcomes(_record(POST_VERIFY))[0].outcome
    assert isinstance(given, PolicyAnswer)
    answered = ServerOutcome(replace(given, status=cast(PolicyStatus, status)), beyond)
    return _differences(car, lambda outcomes: outcomes.__setitem__(0, answered))


def test_a_runner_crash_differs_from_a_server_answer_within_the_runners_limits() -> None:
    assert _runner_failed_and_server_answered("evaluator_crash", beyond=False) != []


def test_a_runner_timeout_differs_from_a_server_answer_within_the_runners_limits() -> None:
    found = _runner_failed_and_server_answered("evaluator_timeout", beyond=False)
    assert [each.field for each in found] == ["status", "status_reason", "policy_reason", "observations"]


def test_a_runner_timeout_matches_a_server_answer_beyond_the_runners_limits() -> None:
    assert _runner_failed_and_server_answered("evaluator_timeout", beyond=True) == []
    assert _runner_failed_and_server_answered("evaluator_memory_limit", beyond=True) == []
    assert _runner_failed_and_server_answered("evaluator_timeout", beyond=True, status="not_applicable") == []


@pytest.mark.parametrize("status", ["fail", "unknown"])
def test_a_runner_timeout_differs_from_a_server_fail_or_unknown_even_beyond_the_runners_limits(status: str) -> None:
    assert _runner_failed_and_server_answered("evaluator_timeout", beyond=True, status=status) != []


def test_a_runner_error_that_does_not_depend_on_the_machine_is_never_matched_by_an_answer() -> None:
    assert _runner_failed_and_server_answered("output_overflow", beyond=True) != []


def test_a_runner_crash_matches_the_servers_own_crash() -> None:
    car = _error_record("evaluator_crash")
    crashed = ServerOutcome(EvaluatorFailure("evaluator_crash", None), False)
    assert _differences(car, lambda outcomes: outcomes.__setitem__(0, crashed)) == []


def test_a_runner_pass_matches_the_same_server_answer_beyond_the_runners_limits() -> None:
    car = _record(POST_VERIFY)
    beyond = [ServerOutcome(outcome.outcome, True) for outcome in _server_outcomes(car)]
    assert policy_result_differences(car, beyond) == []


def test_a_missing_or_extra_outcome_is_refused() -> None:
    car = _record(POST_VERIFY)
    outcomes = _server_outcomes(car)
    for given in (outcomes[:-1], [*outcomes, outcomes[0]], []):
        with pytest.raises(ValueError, match="one outcome for each evaluation it decides again"):
            policy_result_differences(car, given)


def test_an_answer_about_another_subject_is_an_output_contract_violation() -> None:
    car = _record(POST_VERIFY)
    first = _server_outcomes(car)[0].outcome
    assert isinstance(first, PolicyAnswer)
    other = PolicyAnswer({"kind": "change", "key": "sha256:" + "f" * 64}, first.status, first.policy_reason, {})
    found = _differences(car, lambda outcomes: outcomes.__setitem__(0, ServerOutcome(other, False)))
    assert {each.field for each in found} >= {"status", "status_reason"}


LIMITS = EvaluationLimits.model_validate(
    {
        "timeout_seconds": 60,
        "memory_limit": {"bytes": 536870912, "enforced": True, "kind": "rlimit_data"},
        "max_output_bytes": 1054720,
        "evaluations_per_process": 64,
        "capabilities_digest": "sha256:" + "1" * 64,
        "platform": "linux-x86_64",
    }
)


def test_a_process_is_beyond_the_runners_limits_by_its_time_or_its_memory() -> None:
    assert not beyond_the_limits_of(LIMITS, 60.0, 536870912)
    assert beyond_the_limits_of(LIMITS, 60.1, 1)
    assert beyond_the_limits_of(LIMITS, 1.0, 536870913)
    assert not beyond_the_limits_of(LIMITS, 1.0, None)


def test_memory_never_puts_a_process_beyond_limits_the_runner_did_not_enforce() -> None:
    unenforced = LIMITS.model_copy(
        update={"memory_limit": LIMITS.memory_limit.model_copy(update={"enforced": False, "kind": "none"})}
    )
    assert not beyond_the_limits_of(unenforced, 1.0, 10 * 536870912)
    assert beyond_the_limits_of(unenforced, 61.0, 1)
