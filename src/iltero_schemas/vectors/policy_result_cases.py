"""The cases of the policy results a server decides again: what ``cases.json`` of each folder gives for the case
``inputs.json`` writes.

- ``opa_output``: a case gives what the evaluator printed (``printed``, a JSON value) and how many inputs it was given
  (``input_count``); its ``answers`` hold, for each position, the answer (``answer``) or the failure
  (``failure``: its ``reason``) ``opa.answers_from_output`` reads.
- ``evaluation_fields``: a case gives an ``outcome``, an ``answer`` (``subject``, ``status``, ``policy_reason`` and
  ``observations``) or a ``failure`` (its ``reason``), and the ``subject`` the evaluation was about (``kind`` and
  ``key``); its ``fields`` are the four values ``evaluation_fields`` gives (``status``, ``status_reason``,
  ``policy_reason``, ``observations``).
- ``policy_result_differences``: a case names a record vector, the changes it makes to the record (``record_set``, JSON
  Pointers set in the record, read without its integrity checks) and to the outcomes the server got (``changes``: a
  ``position`` among the evaluations decided again, the ``failure`` that outcome is (``reason``) or the fields
  ``answer_set`` replaces in the answer the record states, and ``beyond_runner_limits``), or that a case leaves out its
  last outcome (``leave_out_the_last_outcome``). A case may also repeat one evaluation of the record
  (``repeat_event``: its ``event`` index and the number of ``times`` it is listed): the copies are evaluations of
  resources named like the first one with a number of at least three digits added (``payments`` becomes
  ``payments_001``, ``payments_002``, and so on), each with the key of its own subject, listed in increasing order of
  their keys where the first stood. The server's outcomes start as what the record states; ``cases.json`` adds
  ``decided_again`` (the index of each such evaluation's event, in the order they run), ``groups`` (the same indices
  in the groups the evaluator runs them in),
  the ``outcomes`` and what ``policy_result_differences`` gives (``differences``: ``event_index`` and ``field``), or
  its refusal.
- ``input_event_ties``: a case names the evaluation whose kept input is read (``input_of``) and the evaluation the
  input is compared with (``evaluation``), each by record vector and event index; ``problem`` is what
  ``input_event_problem`` gives, or null.
- ``served_input_parts``: a case names a kept input (``vector`` and ``event``) and what the server served the stage: the
  parts the input carries (``"carried"``) with ``set`` replacing the value of some and ``leave_out`` removing some, or
  ``null`` for a run the tool opened; ``problems`` is what ``served_input_part_problems`` gives.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Mapping
from typing import Any, cast

from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.context import AssuranceContext
from iltero_schemas.models.common.evaluation_batches import all_evaluation_batches
from iltero_schemas.models.common.evaluation_fields import evaluation_fields
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.fields import Identity
from iltero_schemas.models.common.input_event_ties import input_event_problem
from iltero_schemas.models.common.kept_input_reader import read_kept_input
from iltero_schemas.models.common.policy_result_differences import ServerOutcome, policy_result_differences
from iltero_schemas.models.common.served_input_parts import served_input_part_problems
from iltero_schemas.models.common.subjects import subject_key
from iltero_schemas.opa.output import EvaluatorFailure, PolicyAnswer, PolicyStatus, answers_from_output
from iltero_schemas.profiles.stage import SERVER_HELD_PARTS
from iltero_schemas.vectors.kept_files import kept_files_by_digest
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.plans import set_pointer

__all__ = [
    "difference_cases",
    "evaluation_field_cases",
    "output_cases",
    "repeat_event",
    "served_part_cases",
    "tie_cases",
]


def _inputs_of(folder: str) -> list[dict[str, Any]]:
    """The cases ``inputs.json`` of ``folder`` writes."""
    cases: list[dict[str, Any]] = json.loads((VECTORS / folder / "inputs.json").read_text(encoding="utf-8"))["cases"]
    return cases


def _written(outcome: PolicyAnswer | EvaluatorFailure) -> dict[str, Any]:
    if isinstance(outcome, EvaluatorFailure):
        return {"failure": {"reason": outcome.reason}}
    answer = {
        "subject": outcome.subject,
        "status": outcome.status,
        "policy_reason": outcome.policy_reason,
        "observations": outcome.observations,
    }
    return {"answer": answer}


def _read(written: Mapping[str, Any]) -> PolicyAnswer | EvaluatorFailure:
    if "failure" in written:
        return EvaluatorFailure(written["failure"]["reason"], None)
    answer = written["answer"]
    return PolicyAnswer(answer["subject"], answer["status"], answer["policy_reason"], answer["observations"])


def output_cases() -> list[dict[str, Any]]:
    """The cases of ``opa_output``, each with the answer or failure it gives for every position."""
    cases = []
    for case in _inputs_of("opa_output"):
        printed = json.dumps(case["printed"]).encode("utf-8")
        answers = answers_from_output(printed, case["input_count"])
        cases.append({**case, "answers": [_written(answer) for answer in answers]})
    return cases


def evaluation_field_cases() -> list[dict[str, Any]]:
    """The cases of ``evaluation_fields``, each with the four values it gives."""
    cases = []
    for case in _inputs_of("evaluation_fields"):
        found = evaluation_fields(_read(case["outcome"]), case["subject"]["kind"], case["subject"]["key"])
        fields = {
            "status": found.status,
            "status_reason": found.status_reason,
            "policy_reason": found.policy_reason,
            "observations": found.observations,
        }
        cases.append({**case, "fields": fields})
    return cases


def repeat_event(document: dict[str, Any], event: int, times: int) -> None:
    """Replace the evaluation at index ``event`` of ``document`` by ``times`` copies of it, about resources
    named like its resource with ``_001``, ``_002`` and so on added, listed in increasing order of subject key."""
    first = document["events"][event]
    copies = []
    for number in range(1, times + 1):
        copied = copy.deepcopy(first)
        for identity in copied["subject"]["identities"]:
            identity["value"] = f"{identity['value']}_{number:03d}"
        identities = [Identity.model_validate(identity) for identity in copied["subject"]["identities"]]
        copied["subject"]["key"] = subject_key(copied["subject"]["kind"], identities)
        copies.append(copied)
    document["events"][event : event + 1] = sorted(copies, key=lambda copied: copied["subject"]["key"])


def _record_of(case: Mapping[str, Any]) -> CAR:
    document = json.loads((VECTORS / "records" / case["vector"]).read_bytes())
    for pointer, value in case.get("record_set", {}).items():
        set_pointer(document, pointer, copy.deepcopy(value))
    if "repeat_event" in case:
        repeat_event(document, case["repeat_event"]["event"], case["repeat_event"]["times"])
    return CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def _stated(event: AssuranceEvent) -> ServerOutcome:
    """What a server gets that an evaluation of the record states: its answer, or its failure."""
    evaluation = event.evaluation
    if evaluation.status == "error":
        return ServerOutcome(EvaluatorFailure(evaluation.status_reason, None), False)  # type: ignore[arg-type]
    subject = {"kind": event.subject.kind, "key": event.subject.key}
    answer = PolicyAnswer(
        subject, cast(PolicyStatus, evaluation.status), evaluation.policy_reason or "", evaluation.observations or {}
    )
    return ServerOutcome(answer, False)


def _changed(stated: ServerOutcome, change: Mapping[str, Any], event: AssuranceEvent) -> ServerOutcome:
    """The outcome a case's ``change`` makes of the one the record states for ``event``: the failure it names, or the
    answer with the fields of ``answer_set`` replaced (a passing answer with no reason and no observations about the
    event's subject, where the record states an error); ``beyond_runner_limits`` is the case's."""
    if "failure" in change:
        outcome: PolicyAnswer | EvaluatorFailure = _read({"failure": change["failure"]})
    else:
        subject = {"kind": event.subject.kind, "key": event.subject.key}
        plain = {"answer": {"subject": subject, "status": "pass", "policy_reason": "", "observations": {}}}
        written = (_written(stated.outcome) if isinstance(stated.outcome, PolicyAnswer) else plain)["answer"]
        outcome = _read({"answer": written | change["answer_set"]})
    return ServerOutcome(outcome, change["beyond_runner_limits"])


def difference_cases() -> list[dict[str, Any]]:
    """The cases of ``policy_result_differences``, each with the evaluations decided again, the server's outcomes and
    the differences, or the refusal."""
    cases = []
    for case in _inputs_of("policy_result_differences"):
        car = _record_of(case)
        groups = all_evaluation_batches(car)
        order = [index for group in groups for index in group]
        outcomes = [_stated(car.events_if_listed[index]) for index in order]
        for change in case["changes"]:
            position = change["position"]
            outcomes[position] = _changed(outcomes[position], change, car.events_if_listed[order[position]])
        given = outcomes[:-1] if case.get("leave_out_the_last_outcome") else outcomes
        written = [{**_written(each.outcome), "beyond_runner_limits": each.beyond_runner_limits} for each in given]
        result: dict[str, Any] = {"decided_again": order, "groups": groups, "outcomes": written}
        try:
            found = policy_result_differences(car, given)
        except ValueError as error:
            result["refused"] = str(error)
        else:
            result["differences"] = [{"event_index": each.event_index, "field": each.field} for each in found]
        cases.append({**case, **result})
    return cases


def _event(named: Mapping[str, Any]) -> AssuranceEvent:
    car = CAR.model_validate(json.loads((VECTORS / "records" / named["vector"]).read_bytes()))
    event: AssuranceEvent = car.events_if_listed[int(named["event"])]
    return event


def _input_of(named: Mapping[str, Any]) -> AssuranceContext:
    event = _event(named)
    digest = event.provenance.input_digest
    files = kept_files_by_digest(named["vector"].removesuffix(".json"))
    context = read_kept_input(files.get(digest or ""), digest or "")
    if not isinstance(context, AssuranceContext):
        raise ValueError(f"{named['vector']} keeps no input for its event {named['event']}: {context}")
    return context


def tie_cases() -> list[dict[str, Any]]:
    """The cases of ``input_event_ties``, each with the problem ``input_event_problem`` gives, or null."""
    return [
        {**case, "problem": input_event_problem(_input_of(case["input_of"]), _event(case["evaluation"]))}
        for case in _inputs_of("input_event_ties")
    ]


def served_part_cases() -> list[dict[str, Any]]:
    """The cases of ``served_input_parts``, each with the problems ``served_input_part_problems`` gives."""
    cases = []
    for case in _inputs_of("served_input_parts"):
        context = _input_of(case)
        served: dict[str, Any] | None = None
        if case["served"] == "carried":
            document = context.model_dump(mode="json", by_alias=True)
            served = {part: document[part] for part in sorted(SERVER_HELD_PARTS) if document.get(part) is not None}
            served.update(copy.deepcopy(case.get("set", {})))
            for part in case.get("leave_out", []):
                del served[part]
        cases.append({**case, "problems": served_input_part_problems(context, served)})
    return cases
