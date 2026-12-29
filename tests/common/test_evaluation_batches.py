"""Which evaluations a server decides again, and the groups the evaluator processes run them in."""

from __future__ import annotations

import copy
import json
from typing import Any, cast

import pytest

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.evaluation_batches import (
    INPUT_SIZE_NOT_GIVEN,
    decided_again_order,
    evaluation_batches,
    evaluation_counts,
    is_decided_again,
    policy_results_when_decided_again,
)
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.fields import Identity
from iltero_schemas.models.common.subjects import subject_key
from iltero_schemas.opa.limits import EVALUATIONS_PER_PROCESS, INPUT_BYTES_PER_PROCESS
from tests.conftest import VECTORS

RECORDS = VECTORS / "records"
SCANNED: dict[str, Any] = json.loads(
    (RECORDS / "iac" / "tracked_run_scanned_with_the_served_mapping.json").read_bytes()
)
POST_VERIFY: dict[str, Any] = json.loads((RECORDS / "iac" / "tracked_run_post_verify.json").read_bytes())
RUNTIME_CHECK: dict[str, Any] = json.loads((RECORDS / "iac" / "tracked_run_runtime_check.json").read_bytes())
PRE_DEPLOY_EVENT = 2


def _record(document: dict[str, Any]) -> CAR:
    return CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def _event(document: dict[str, Any], index: int) -> AssuranceEvent:
    return AssuranceEvent.model_validate(document["events"][index])


def _copies(count: int, *, of: int = PRE_DEPLOY_EVENT, **changes: str) -> list[dict[str, Any]]:
    """``count`` copies of an evaluation of the post-verify record, its assertion's id and version changed."""
    copies = []
    for _ in range(count):
        event = copy.deepcopy(POST_VERIFY["events"][of])
        event["assertion"].update(changes)
        copies.append(event)
    return copies


def _with_events(events: list[dict[str, Any]], document: dict[str, Any] = POST_VERIFY) -> CAR:
    """The record of ``document`` holding ``events`` instead: each event is read as an event, the record's own checks of
    how its events agree with its stages are not made."""
    held = [AssuranceEvent.model_validate(event) for event in events]
    return _record(document).model_copy(update={"events": held})


def test_an_opa_evaluation_with_an_input_is_decided_again_whatever_its_status() -> None:
    statuses = {_event(POST_VERIFY, index).evaluation.status for index in range(1, 12)}
    assert {"pass", "unknown", "not_applicable"} <= statuses
    assert all(is_decided_again(_event(POST_VERIFY, index)) for index in range(1, 12))
    errored = copy.deepcopy(POST_VERIFY["events"][PRE_DEPLOY_EVENT])
    errored["evaluation"].update(status="error", status_reason="evaluator_crash", policy_reason=None, observations=None)
    assert is_decided_again(AssuranceEvent.model_validate(errored))


def test_an_error_with_an_input_is_decided_again_with_the_evaluations_beside_it() -> None:
    first = copy.deepcopy(POST_VERIFY["events"][PRE_DEPLOY_EVENT])
    first["evaluation"].update(status="error", status_reason="evaluator_timeout", policy_reason=None, observations=None)
    second = copy.deepcopy(POST_VERIFY["events"][PRE_DEPLOY_EVENT + 1])
    car = _with_events([first, second])
    assert decided_again_order(car) == [0, 1]


def test_a_scanner_evaluation_and_one_with_no_input_are_not_decided_again() -> None:
    scanners = [_event(SCANNED, index) for index in range(len(SCANNED["events"]))]
    from_scanners = [event for event in scanners if event.engine not in ("opa", "none")]
    assert from_scanners and not any(is_decided_again(event) for event in from_scanners)
    no_subject = _event(POST_VERIFY, 0)
    assert no_subject.engine == "opa" and no_subject.provenance.input_digest is None
    assert not is_decided_again(no_subject)


def test_an_event_naming_an_input_but_no_evaluator_is_not_decided_again() -> None:
    event = copy.deepcopy(POST_VERIFY["events"][PRE_DEPLOY_EVENT])
    event["provenance"].update(evaluator=None, bundle=None, compiled_digest=None, compiler=None)
    event["evaluation"].update(
        status="not_evaluated", status_reason="evaluator_unavailable", policy_reason=None, observations=None
    )
    named = AssuranceEvent.model_validate(event)
    assert named.provenance.input_digest is not None and not is_decided_again(named)


def _sizes(car: CAR, size: int = 1) -> dict[str, int]:
    """Every input the record's evaluations name, each of ``size`` bytes."""
    return {str(event.provenance.input_digest): size for event in car.events_if_listed}


def test_the_inputs_of_one_assertion_are_cut_by_their_size_too() -> None:
    car = _with_events(_copies(5))
    batches = evaluation_batches(car, Stage.PRE_DEPLOY, _sizes(car, INPUT_BYTES_PER_PROCESS // 2))
    assert batches == [[0, 1], [2, 3], [4]]
    assert decided_again_order(car) == list(range(5))


def test_an_input_whose_size_is_not_given_is_refused() -> None:
    with pytest.raises(ValueError, match=INPUT_SIZE_NOT_GIVEN):
        evaluation_batches(_with_events(_copies(2)), Stage.PRE_DEPLOY, {})


def test_the_order_of_one_stage_is_its_part_of_the_order_of_all() -> None:
    car = _record(POST_VERIFY)
    stages = [Stage.PLAN, Stage.PRE_DEPLOY, Stage.POST_DEPLOY, Stage.POST_VERIFY]
    assert [index for stage in stages for index in decided_again_order(car, stage=stage)] == decided_again_order(car)
    with pytest.raises(ValueError, match="not a valid Stage"):
        decided_again_order(car, stage=cast(Stage, "no_stage"))


def test_seventy_inputs_of_one_assertion_make_two_processes() -> None:
    car = _with_events(_copies(70))
    batches = evaluation_batches(car, Stage.PRE_DEPLOY, _sizes(car))
    assert [len(batch) for batch in batches] == [EVALUATIONS_PER_PROCESS, 70 - EVALUATIONS_PER_PROCESS]
    assert [index for batch in batches for index in batch] == list(range(70))


def test_a_batch_never_spans_assertions() -> None:
    car = _with_events([*_copies(3), *_copies(2, of=PRE_DEPLOY_EVENT + 1)])
    ids = {event.assertion.id for event in car.events_if_listed}
    assert len(ids) == 2
    batches = evaluation_batches(car, Stage.PRE_DEPLOY, _sizes(car))
    assert [len(batch) for batch in batches] == [3, 2]
    assert all(len({car.events_if_listed[index].assertion.id for index in batch}) == 1 for batch in batches)


def test_assertions_run_sorted_by_id_and_version() -> None:
    later = _copies(1, id="ILT.IAC.CHANGE.TIMING.ZZZ", version="1.0.0")
    earlier_version = _copies(1, id="ILT.IAC.CHANGE.TIMING.ZZZ", version="0.9.0")
    first = _copies(1, id="ILT.IAC.CHANGE.TIMING.AAA", version="1.0.0")
    car = _with_events([*later, *earlier_version, *first])
    assert [index for batch in evaluation_batches(car, Stage.PRE_DEPLOY, _sizes(car)) for index in batch] == [2, 1, 0]


def test_assertions_with_no_subject_or_only_scanners_run_no_process() -> None:
    no_subject = _event(POST_VERIFY, 0)
    assert no_subject.evaluation.stage is Stage.PLAN and not is_decided_again(no_subject)
    car = _record(POST_VERIFY)
    assert evaluation_batches(car, Stage.PLAN, _sizes(car)) == []
    scanned = _record(SCANNED)
    decided = decided_again_order(scanned)
    assert len(decided) == evaluation_counts(scanned)[1] < len(scanned.events_if_listed)


def test_an_assertion_with_no_subject_keeps_its_place_in_event_order() -> None:
    car = _with_events([_copies(1, of=0)[0], *_copies(2)])
    assert evaluation_batches(car, Stage.PLAN, _sizes(car)) == []
    assert evaluation_batches(car, Stage.PRE_DEPLOY, _sizes(car)) == [[1, 2]]


def test_a_stage_with_no_evaluator_runs_no_process() -> None:
    car = _record(RUNTIME_CHECK)
    assert evaluation_batches(car, Stage.RUNTIME, _sizes(car)) == []
    assert decided_again_order(car) == []


def test_postponed_checks_run_after_the_post_verify_stages_own_in_their_listed_order() -> None:
    document = json.loads((RECORDS / "iac" / "local_run_postponed_settled.json").read_bytes())
    car = _record(document)
    verify = [index for index, event in enumerate(car.events_if_listed) if event.evaluation.stage is Stage.POST_VERIFY]
    listed = car.stages[Stage.PLAN].postponed_checks
    assert listed is not None and len(listed) == 1
    (settled,) = (index for index in verify if car.events_if_listed[index].subject.key == listed[0].subject_key)
    (own,) = (index for index in verify if index != settled)
    assert evaluation_batches(car, Stage.POST_VERIFY, _sizes(car)) == [[own], [settled]]


def test_a_postponed_checks_inputs_follow_the_order_the_plan_stage_lists_them() -> None:
    document = json.loads((RECORDS / "iac" / "local_run_postponed_settled.json").read_bytes())
    car = _record(document)
    plan = car.stages[Stage.PLAN]
    assert plan.postponed_checks is not None
    settled_id = plan.postponed_checks[0].assertion.id
    first = next(
        i
        for i, e in enumerate(car.events_if_listed)
        if e.assertion.id == settled_id and e.evaluation.stage is Stage.POST_VERIFY
    )
    second_event = copy.deepcopy(document["events"][first])
    other = Identity(scheme="terraform_address", scope={"unit": "root"}, value="local_file.other")
    second_event["subject"].update(key=subject_key("resource", [other]), identities=[other.model_dump(mode="json")])
    second_check = plan.postponed_checks[0].model_copy(update={"subject_key": second_event["subject"]["key"]})
    listed = [second_check, plan.postponed_checks[0]]
    held = [*car.listed_events, AssuranceEvent.model_validate(second_event)]
    stages = {**car.stages, Stage.PLAN: plan.model_copy(update={"postponed_checks": listed})}
    changed = car.model_copy(update={"events": held, "stages": stages})
    assert evaluation_batches(changed, Stage.POST_VERIFY, _sizes(changed))[-1] == [len(held) - 1, first]


def test_the_server_states_same_results_for_a_record_that_holds_an_evaluation_to_decide_again() -> None:
    assert policy_results_when_decided_again(_record(POST_VERIFY)) == "same_results"
    assert policy_results_when_decided_again(_record(RUNTIME_CHECK)) == "no_result_to_decide_again"


def test_the_counts_split_the_evaluations_by_what_decided_them() -> None:
    assert evaluation_counts(_record(POST_VERIFY)) == (12, 11, 0, 1)
    total, again, scanners, other = evaluation_counts(_record(SCANNED))
    assert (total, again, scanners + other + again) == (8, 5, 8) and scanners == 3


def test_a_stage_given_as_text_is_the_stage_it_names_and_another_name_is_refused() -> None:
    car = _record(POST_VERIFY)
    given = evaluation_batches(car, cast(Stage, "pre_deploy"), _sizes(car))
    assert given and given == evaluation_batches(car, Stage.PRE_DEPLOY, _sizes(car))
    with pytest.raises(ValueError, match="not a valid Stage"):
        evaluation_batches(car, cast(Stage, "no_stage"), _sizes(car))
