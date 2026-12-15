"""The one order a record lists its evaluations, postponed checks and three small lists in."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.event_order import (
    event_order,
    events_order_problem,
    one_version_of_each_assertion_problem,
    sorted_events,
)
from iltero_schemas.models.common.subjects import check_identities_order
from iltero_schemas.models.iac.postponed_checks import PostponedCheck, check_postponed_checks, sorted_postponed_checks
from tests.conftest import VECTORS
from tests.iac.runtime_records import with_events


def _vector(name: str) -> dict[str, Any]:
    document: dict[str, Any] = json.loads((VECTORS / "records" / name).read_text(encoding="utf-8"))
    return document


SCANNED = _vector("iac/local_run_scanned.json")
DEPLOYED = _vector("iac/local_run_deployed.json")
RUNTIME_CHECK = with_events("iac/tracked_run_runtime_check")
POSTPONED = _vector("iac/local_run_postponed_storage_encryption.json")


def _events(document: dict[str, Any]) -> list[AssuranceEvent]:
    return [AssuranceEvent.model_validate(event) for event in document["events"]]


def test_events_are_listed_by_stage_then_by_assertion_version_digest_subject_and_evaluator() -> None:
    events = _events(SCANNED)
    assert [event_order(event) for event in events[:1]] == [
        (
            events[0].assertion.id,
            events[0].assertion.version,
            events[0].assertion.digest,
            events[0].subject.key or "",
            events[0].engine,
        )
    ]
    assert sorted_events(reversed(events)) == events
    assert sorted_events(events) == events


def test_a_stage_that_runs_earlier_is_listed_first_whatever_its_assertions_are_called() -> None:
    events = _events(DEPLOYED)
    stages = [event.evaluation.stage for event in events]
    assert len(set(stages)) > 1
    assert [event.evaluation.stage for event in sorted_events(reversed(events))] == stages


def test_an_evaluation_with_no_subject_is_listed_before_those_of_the_same_assertion_with_a_subject() -> None:
    events = _events(SCANNED)
    with_subject = next(event for event in events if event.subject.key is not None)
    without = with_subject.model_copy(update={"subject": with_subject.subject.model_copy(update={"key": None})})
    assert event_order(without)[3] == ""
    assert sorted_events([with_subject, without]) == [without, with_subject]


def test_the_evaluator_decides_between_two_evaluations_of_one_assertion_and_subject() -> None:
    events = _events(SCANNED)
    first = next(
        event
        for event in events
        if sum((other.assertion.id, other.subject.key) == (event.assertion.id, event.subject.key) for other in events)
        > 1
    )
    same = [
        event for event in events if (event.assertion.id, event.subject.key) == (first.assertion.id, first.subject.key)
    ]
    assert [event.engine for event in sorted_events(same)] == sorted(event.engine for event in same)


def test_a_stage_lists_its_evaluations_in_increasing_order() -> None:
    events = _events(SCANNED)
    assert events_order_problem(events) is None
    assert events_order_problem(events[::-1]) is not None
    assert events_order_problem([events[0], events[0]]) is not None


def test_a_stage_holds_one_version_and_one_document_of_each_assertion() -> None:
    events = _events(SCANNED)
    twin = next(event for event in events if sum(e.assertion.id == event.assertion.id for e in events) > 1)
    other_version = twin.model_copy(update={"assertion": twin.assertion.model_copy(update={"version": "2.0.0"})})
    other_document = twin.model_copy(
        update={"assertion": twin.assertion.model_copy(update={"digest": "sha256:" + "a" * 64})}
    )
    assert one_version_of_each_assertion_problem(events) is None
    for changed in (other_version, other_document):
        problem = one_version_of_each_assertion_problem([twin, changed])
        assert problem == f"a stage holds one version and one document of {twin.assertion.id}"


def test_a_record_whose_events_are_out_of_order_is_refused_with_the_stage_named() -> None:
    document = copy.deepcopy(SCANNED)
    document["events"][0], document["events"][1] = document["events"][1], document["events"][0]
    with pytest.raises(ValidationError, match="the plan stage: the evaluations of a stage are in increasing order"):
        CAR.model_validate(document)


def test_a_record_with_one_evaluation_listed_twice_is_still_refused_for_its_repeat() -> None:
    document = copy.deepcopy(SCANNED)
    document["events"].insert(1, copy.deepcopy(document["events"][0]))
    with pytest.raises(ValidationError, match="a stage evaluates an assertion once per subject and evaluator"):
        CAR.model_validate(document)


def test_a_runtime_stage_lists_its_evaluations_in_the_same_order_as_every_other_stage() -> None:
    events = _events(RUNTIME_CHECK)
    assert events == sorted_events(events)
    assert {event.evaluation.stage for event in events} == {Stage.RUNTIME}


def test_a_stage_lists_its_scanner_reports_in_order_of_their_tool() -> None:
    document = copy.deepcopy(SCANNED)
    reports = document["stages"]["plan"]["scanners"]["reports"]
    assert [report["tool"] for report in reports] == sorted(report["tool"] for report in reports)
    reports.reverse()
    with pytest.raises(ValidationError, match="scanner reports are listed in order of their tool"):
        CAR.model_validate(document)


def test_a_stage_lists_its_postponed_checks_by_assertion_version_digest_and_subject() -> None:
    car = CAR.model_validate(POSTPONED)
    plan = car.stages[Stage.PLAN]
    assert plan.postponed_checks is not None
    first = plan.postponed_checks[0]
    later = PostponedCheck.model_validate({**first.model_dump(), "subject_key": "sha256:" + "f" * 64})
    earlier = PostponedCheck.model_validate({**first.model_dump(), "subject_key": "sha256:" + "0" * 64})
    assert sorted_postponed_checks([later, earlier]) == [earlier, later]
    assert sorted_postponed_checks([later, first, earlier]) == sorted([later, first, earlier], key=lambda c: c.key)


def test_a_plan_stage_that_lists_postponed_checks_out_of_order_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    car = CAR.model_validate(POSTPONED)
    plan = car.stages[Stage.PLAN]
    assert plan.postponed_checks is not None
    first = plan.postponed_checks[0]
    later = first.model_copy(update={"subject_key": "sha256:" + "f" * 64})
    found = {first.key: (car.events_if_listed[0], first.path), later.key: (car.events_if_listed[0], first.path)}
    monkeypatch.setattr("iltero_schemas.models.iac.postponed_checks.postponable_checks", lambda _events: found)
    stage = plan.model_copy(update={"postponed_checks": [later, first]})
    with pytest.raises(ValueError, match="lists its postponed checks in order"):
        check_postponed_checks(car.model_copy(update={"stages": {Stage.PLAN: stage}}))


def test_a_subject_lists_its_local_identity_before_its_cloud_identity() -> None:
    event = next(event for event in _events(RUNTIME_CHECK) if len(event.subject.identities) == 2)
    check_identities_order(event.subject.identities)
    with pytest.raises(ValueError, match="local identity before its cloud identity"):
        check_identities_order(event.subject.identities[::-1])
    document = copy.deepcopy(RUNTIME_CHECK)
    listed = next(item for item in document["events"] if len(item["subject"]["identities"]) == 2)
    listed["subject"]["identities"].reverse()
    with pytest.raises(ValidationError, match="local identity before its cloud identity"):
        AssuranceEvent.model_validate(listed)
