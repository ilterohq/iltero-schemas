"""The order a runtime stage keeps its evaluations in when its reading holds more than it may list, and what a reader
accepts of the evaluations a stage cut short dropped."""

from __future__ import annotations

import json
from typing import Any

import pytest

from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.event_order import event_order, sorted_events
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.iac.runtime_cut_short import cut_short_order
from iltero_schemas.models.iac.runtime_scanner_problems import runtime_scanner_problems
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.reader_files import reader_kept_files
from tests.conftest import VECTORS
from tests.iac.test_change_types_runtime_check import _event
from tests.iac.test_models_runtime_scanner_problems import LOCAL, TRACKED, _record


def _cut_short_after(kept: int, name: str = TRACKED) -> tuple[CAR, KeptFiles]:
    """The record of ``name`` whose stage was cut short for its evaluations: it lists only the first ``kept`` of them in
    the order the contract fixes, and says so."""
    document = _record(name)
    files = reader_kept_files(document, dict(kept_files_of(name)))
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    stage = car.stages[Stage.RUNTIME]
    cut = stage.coverage.truncated.model_copy(
        update={"value": True, "limit": kept, "reason": "evaluations_over_the_limit"}
    )
    short = stage.model_copy(update={"coverage": stage.coverage.model_copy(update={"truncated": cut})})
    ordered = sorted(car.events, key=cut_short_order)
    return car.model_copy(update={"stages": {Stage.RUNTIME: short}, "events": ordered[:kept]}), files


def test_an_honest_stage_cut_short_for_its_evaluations_is_not_refused_for_the_ones_it_dropped() -> None:
    car, files = _cut_short_after(1)
    assert isinstance(car.change, IacRuntimeCheck)
    assert [event.evaluation.status for event in car.events] == ["fail"]
    assert runtime_scanner_problems(car, car.change, files) == []


def test_a_stage_not_cut_short_that_lacks_an_evaluation_is_refused() -> None:
    car, files = _cut_short_after(1)
    assert isinstance(car.change, IacRuntimeCheck)
    stage = car.stages[Stage.RUNTIME]
    whole = stage.coverage.truncated.model_copy(update={"value": False, "limit": None, "reason": None})
    open_stage = stage.model_copy(update={"coverage": stage.coverage.model_copy(update={"truncated": whole})})
    other = car.model_copy(update={"stages": {Stage.RUNTIME: open_stage}})
    assert isinstance(other.change, IacRuntimeCheck)
    assert ("stages.runtime.scanners", "keeps a prowler report that gives an evaluation the record lacks") in (
        runtime_scanner_problems(other, other.change, files)
    )


def test_a_stage_cut_short_that_dropped_an_evaluation_before_one_it_kept_is_refused() -> None:
    car, files = _cut_short_after(1)
    assert isinstance(car.change, IacRuntimeCheck)
    passing = next(event for event in CAR.model_validate(_record(TRACKED)).events if event.evaluation.status == "pass")
    other = car.model_copy(update={"events": [passing]})
    assert isinstance(other.change, IacRuntimeCheck)
    assert runtime_scanner_problems(other, other.change, files) == [
        ("stages.runtime.scanners", "keeps a prowler report that gives an evaluation the record lacks")
    ]


def test_an_honest_local_stage_cut_short_for_its_evaluations_is_not_refused_for_the_ones_it_dropped() -> None:
    car, files = _cut_short_after(2, LOCAL)
    assert isinstance(car.change, IacRuntimeCheck)
    assert len(car.events) == 2
    assert runtime_scanner_problems(car, car.change, files) == []


def _vector_event(description: dict[str, Any]) -> AssuranceEvent:
    """The runtime evaluation a case of ``runtime_cut_short_order`` describes."""
    event = _event(description["status"], description["assertion_id"], description["subject_key"])
    named = description["evaluator"]
    evaluator = None
    if named is not None:
        evaluator = event.provenance.evaluator.model_copy(  # type: ignore[union-attr]
            update={"engine": named["engine"], "version": named["version"], "digest": named["digest"]}
        )
    provenance = event.provenance.model_copy(update={"evaluator": evaluator})
    subject = event.subject.model_copy(update={"key": description["subject_key"]})
    return event.model_copy(update={"provenance": provenance, "subject": subject})


ORDER_CASES = json.loads((VECTORS / "runtime_cut_short_order" / "cases.json").read_text(encoding="utf-8"))["cases"]


@pytest.mark.parametrize("case", ORDER_CASES, ids=lambda case: case["name"])
def test_the_order_of_a_cut_short_stage_is_the_one_the_vectors_give(case: dict[str, Any]) -> None:
    named = {each["name"]: _vector_event(each) for each in case["events"]}
    kept = sorted(named, key=lambda name: cut_short_order(named[name]))
    assert kept == case["kept_order"]
    assert sorted(case["kept_order"]) == sorted(named)


@pytest.mark.parametrize("case", ORDER_CASES, ids=lambda case: case["name"])
def test_the_evaluations_a_cut_short_stage_keeps_are_then_listed_in_the_order_every_stage_lists_them_in(
    case: dict[str, Any],
) -> None:
    named = {each["name"]: _vector_event(each) for each in case["events"]}
    kept = sorted(named.values(), key=cut_short_order)
    listed = sorted_events(kept)
    assert sorted(map(id, listed)) == sorted(map(id, kept))
    assert [event_order(event) for event in listed] == sorted(event_order(event) for event in kept)
