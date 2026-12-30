"""The policy result vectors are reproduced from each case alone: the evaluator's output, the four values of an
evaluation, the comparison of policy results, the ties of an input and the check of the served parts."""

from __future__ import annotations

import copy
import json
from functools import partial
from typing import Any

import pytest

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.context import AssuranceContext
from iltero_schemas.models.common.evaluation_batches import (
    all_evaluation_batches,
    decided_again_order,
    evaluation_batches,
)
from iltero_schemas.models.common.evaluation_fields import evaluation_fields
from iltero_schemas.models.common.fields import Identity
from iltero_schemas.models.common.input_event_ties import input_event_problem
from iltero_schemas.models.common.kept_input_reader import read_kept_input
from iltero_schemas.models.common.policy_result_differences import (
    group_result_differences,
    policy_result_differences,
)
from iltero_schemas.models.common.served_input_parts import served_input_part_problems
from iltero_schemas.models.common.subjects import subject_key
from iltero_schemas.opa.output import EvaluatorFailure, PolicyAnswer, answers_from_output
from iltero_schemas.vectors.kept_files import kept_files_by_digest
from iltero_schemas.vectors.plans import set_pointer
from tests.conftest import VECTORS


def _cases(folder: str) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = json.loads((VECTORS / folder / "cases.json").read_text(encoding="utf-8"))["cases"]
    return cases


def _read(written: dict[str, Any]) -> PolicyAnswer | EvaluatorFailure:
    if "failure" in written:
        return EvaluatorFailure(written["failure"]["reason"], None)
    answer = written["answer"]
    return PolicyAnswer(answer["subject"], answer["status"], answer["policy_reason"], answer["observations"])


def _written(outcome: PolicyAnswer | EvaluatorFailure) -> dict[str, Any]:
    if isinstance(outcome, EvaluatorFailure):
        return {"failure": {"reason": outcome.reason}}
    fields = {"subject": outcome.subject, "status": outcome.status, "policy_reason": outcome.policy_reason}
    return {"answer": {**fields, "observations": outcome.observations}}


def _car(case: dict[str, Any]) -> CAR:
    document = json.loads((VECTORS / "records" / case["vector"]).read_bytes())
    for pointer, value in case.get("record_set", {}).items():
        set_pointer(document, pointer, copy.deepcopy(value))
    if "repeat_event" in case:
        _repeat(document, case["repeat_event"]["event"], case["repeat_event"]["times"])
    return CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def _repeat(document: dict[str, Any], index: int, times: int) -> None:
    """The record with its evaluation ``index`` listed ``times`` times, about resources numbered ``_001`` and on, in
    increasing order of their subject keys, as a case of ``policy_result_differences`` describes."""
    copies = []
    for number in range(1, times + 1):
        event = copy.deepcopy(document["events"][index])
        for identity in event["subject"]["identities"]:
            identity["value"] += f"_{number:03d}"
        identities = [Identity.model_validate(each) for each in event["subject"]["identities"]]
        event["subject"]["key"] = subject_key(event["subject"]["kind"], identities)
        copies.append(event)
    document["events"][index : index + 1] = sorted(copies, key=lambda event: event["subject"]["key"])


OUTPUT = _cases("opa_output")
FIELDS = _cases("evaluation_fields")
DIFFERENCES = _cases("policy_result_differences")
TIES = _cases("input_event_ties")
SERVED = _cases("served_input_parts")


@pytest.mark.parametrize("case", OUTPUT, ids=[case["name"] for case in OUTPUT])
def test_every_opa_output_vector_gives_its_answers(case: dict[str, Any]) -> None:
    found = answers_from_output(json.dumps(case["printed"]).encode("utf-8"), case["input_count"])
    assert [_written(each) for each in found] == case["answers"]


@pytest.mark.parametrize("case", FIELDS, ids=[case["name"] for case in FIELDS])
def test_every_evaluation_fields_vector_gives_its_four_values(case: dict[str, Any]) -> None:
    found = evaluation_fields(_read(case["outcome"]), case["subject"]["kind"], case["subject"]["key"])
    assert {
        "status": found.status,
        "status_reason": found.status_reason,
        "policy_reason": found.policy_reason,
        "observations": found.observations,
    } == case["fields"]


@pytest.mark.parametrize("case", DIFFERENCES, ids=[case["name"] for case in DIFFERENCES])
def test_every_policy_result_difference_vector_gives_its_differences(case: dict[str, Any]) -> None:
    car = _car(case)
    stage = Stage(case["stage"]) if "stage" in case else None
    sizes = case["input_sizes"]
    if "group" in case:
        assert case["groups"] == [case["group"]]
        compare = partial(group_result_differences, car, case["group"])
    else:
        groups = all_evaluation_batches(car, sizes) if stage is None else evaluation_batches(car, stage, sizes)
        assert groups == case["groups"]
        assert decided_again_order(car, stage=stage) == case["decided_again"]
        compare = partial(policy_result_differences, car, stage=stage)
    assert [index for group in case["groups"] for index in group] == case["decided_again"]
    outcomes = [_read(each) for each in case["outcomes"]]
    if "message" in case:
        with pytest.raises(ValueError) as refused:
            compare(outcomes)
        assert str(refused.value) == case["message"]
        return
    found = [{"event_index": each.event_index, "field": each.field} for each in compare(outcomes)]
    assert found == case["differences"]


def _input_and_event(named: dict[str, Any]) -> tuple[AssuranceContext, Any]:
    car = CAR.model_validate(json.loads((VECTORS / "records" / named["vector"]).read_bytes()))
    event = car.events_if_listed[named["event"]]
    digest = event.provenance.input_digest
    assert digest is not None
    context = read_kept_input(kept_files_by_digest(named["vector"].removesuffix(".json"))[digest], digest)
    assert isinstance(context, AssuranceContext)
    return context, event


@pytest.mark.parametrize("case", TIES, ids=[case["name"] for case in TIES])
def test_every_input_event_tie_vector_gives_its_problem(case: dict[str, Any]) -> None:
    context, _ = _input_and_event(case["input_of"])
    _, event = _input_and_event(case["evaluation"])
    assert input_event_problem(context, event) == case["problem"]


@pytest.mark.parametrize("case", SERVED, ids=[case["name"] for case in SERVED])
def test_every_served_input_part_vector_gives_its_problems(case: dict[str, Any]) -> None:
    context, _ = _input_and_event(case)
    served: dict[str, Any] | None = None
    if case["served"] == "carried":
        carried = context.model_dump(mode="json", by_alias=True)
        parts = (
            "approvals",
            "commit_review",
            "evaluations",
            "verified_source",
            "attestation_outcome",
            "apply_job_details",
        )
        served = {part: carried[part] for part in parts if carried.get(part) is not None}
        served.update(case.get("set", {}))
        for part in case.get("leave_out", []):
            del served[part]
    assert served_input_part_problems(context, served) == case["problems"]


def test_the_policy_result_vectors_cover_each_field_and_the_process_failure_rule() -> None:
    fields = {each["field"] for case in DIFFERENCES for each in case.get("differences", [])}
    assert fields == {"status", "status_reason", "policy_reason", "observations"}
    names = {case["name"] for case in DIFFERENCES}
    for failure in ("timeout", "memory_limit", "crash"):
        assert f"a_stated_{failure}_is_accepted_when_the_server_got_a_pass" in names
        assert f"a_stated_{failure}_is_refused_when_the_servers_own_process_failed_the_same_way" in names
    assert any(case.get("message") for case in DIFFERENCES)


def test_more_inputs_of_one_assertion_than_a_process_takes_run_in_groups_of_at_most_sixty_four() -> None:
    (case,) = [each for each in DIFFERENCES if each["name"] == "seventy_inputs_of_one_assertion_run_in_two_groups"]
    assert [len(group) for group in case["groups"]] == [1, 1, 64, 6, 1, 1]
    assert case["differences"] == []


def test_inputs_that_take_more_bytes_together_than_a_process_reads_run_in_more_groups() -> None:
    by_name = {each["name"]: each for each in DIFFERENCES}
    six = by_name["five_inputs_of_six_mebibytes_run_two_to_a_group"]
    assert [len(group) for group in six["groups"] if len(group) > 1] == [2, 2]
    largest = by_name["an_input_of_the_largest_size_runs_alone"]
    assert all(len(group) == 1 for group in largest["groups"])
