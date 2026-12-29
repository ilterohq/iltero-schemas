"""Where the policy results a server decided again differ from the ones a record states.

A server that opened a run decides again each evaluation of a record that ``evaluation_batches.is_decided_again``
selects, from the input the record keeps and the assertion of the bundle it served. ``policy_result_differences``
compares what it got with what the record states, in four values (``evaluation_fields``): the status, the reason for
it, the policy's own reason and its observations. The observations are compared by their canonical JSON (RFC 8785), so
``true`` and ``1`` differ.

A failure of the evaluator process (a timeout, running out of memory, a crash) depends on the machine. So an evaluation
the record states as an error for one of those is accepted when the server got an answer of ``pass`` or
``not_applicable``: stating the error gave the record no better result than that answer. An answer of ``fail`` or
``unknown`` differs, and the record is refused, so the pipeline runs again.

A failure of the server's own process is never an answer, not even to an evaluation the record states as the same
failure, so ``policy_result_differences`` raises ``ValueError`` for one. The server tries again. If its evaluator fails
each time, it refuses the record (``opa.limits``): one input can cause that failure, so the record is never accepted for
it.

The three failures that come from the policy and its input (``policy_evaluation_error``, ``output_overflow`` and
``output_contract_violation``) are the same on every machine, and are compared as any other result is. For the first
two, the server runs a group again exactly as the program that wrote the record does
(``opa.groups.needs_a_process_for_each_input``).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal, get_args

from iltero_schemas.canonical.common.encoding import canonical_bytes
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.evaluation_batches import decided_again_order, is_decided_again
from iltero_schemas.models.common.evaluation_fields import EvaluationFields, evaluation_fields
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.opa.output import EvaluatorFailure, PolicyAnswer

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR

__all__ = [
    "ANSWERS_ACCEPTED_FOR_A_PROCESS_FAILURE",
    "DifferingField",
    "FIELDS",
    "NOT_AN_ANSWER",
    "NOT_DECIDED_AGAIN",
    "ONE_OUTCOME_FOR_EACH",
    "PROCESS_FAILURE_REASONS",
    "PolicyResultDifference",
    "group_result_differences",
    "policy_result_differences",
    "stated_process_failures",
    "states_a_process_failure",
]

# The errors a record states for a process that failed, which depend on the machine it ran on.
PROCESS_FAILURE_REASONS = frozenset({"evaluator_timeout", "evaluator_memory_limit", "evaluator_crash"})
# The server's answers that are accepted for an evaluation the record states as one of those errors.
ANSWERS_ACCEPTED_FOR_A_PROCESS_FAILURE = frozenset({"pass", "not_applicable"})
DifferingField = Literal["status", "status_reason", "policy_reason", "observations"]
FIELDS: tuple[DifferingField, ...] = get_args(DifferingField)

ONE_OUTCOME_FOR_EACH = "the server gives one outcome for each evaluation it decides again"
NOT_DECIDED_AGAIN = "a group names only evaluations of the record that the server decides again, each once"
NOT_AN_ANSWER = "a failure of the server's own evaluator process is not an answer to compare"


@dataclass(frozen=True)
class PolicyResultDifference:
    """One value of one evaluation that differs: the index of the event in the record, and the value's name (one of
    ``FIELDS``)."""

    event_index: int
    field: DifferingField


def states_a_process_failure(event: AssuranceEvent) -> bool:
    """Whether the record states ``event`` as an error of the evaluator's process (``PROCESS_FAILURE_REASONS``)."""
    return event.evaluation.status == "error" and event.evaluation.status_reason in PROCESS_FAILURE_REASONS


def stated_process_failures(car: CAR) -> int:
    """How many of the evaluations the server decides again the record states as an error of the evaluator's process. In
    a record the server accepted, it got ``pass`` or ``not_applicable`` for each of them."""
    return sum(is_decided_again(event) and states_a_process_failure(event) for event in car.events_if_listed)


def _bytes_of(fields: EvaluationFields, field: DifferingField) -> bytes:
    return canonical_bytes(getattr(fields, field))


def _differences_of(event: AssuranceEvent, outcome: PolicyAnswer | EvaluatorFailure) -> list[DifferingField]:
    """The values of ``event`` that differ from what the server got."""
    if isinstance(outcome, EvaluatorFailure) and outcome.reason in PROCESS_FAILURE_REASONS:
        raise ValueError(NOT_AN_ANSWER)
    evaluation = event.evaluation
    stated = EvaluationFields(
        evaluation.status, evaluation.status_reason, evaluation.policy_reason, evaluation.observations
    )
    got = evaluation_fields(outcome, event.subject.kind, event.subject.key)
    if states_a_process_failure(event) and got.status in ANSWERS_ACCEPTED_FOR_A_PROCESS_FAILURE:
        return []
    return [field for field in FIELDS if _bytes_of(stated, field) != _bytes_of(got, field)]


def group_result_differences(
    car: CAR, group: Sequence[int], outcomes: Sequence[PolicyAnswer | EvaluatorFailure]
) -> list[PolicyResultDifference]:
    """Every value that differs from what the server got in the evaluations of one evaluator process: ``group`` holds
    their indices in the record's events, as ``evaluation_batches.evaluation_batches`` gives them, and ``outcomes`` one
    outcome for each, in that order. The differences are in that order, the values of each evaluation in the order of
    ``FIELDS``. A server that compares each group as it finishes keeps a difference found before a later group fails.
    When ``opa.groups.needs_a_process_for_each_input`` is true of what the group's one process gave, ``outcomes`` are
    those of the processes that ran each input alone, never the group's: this function cannot tell them apart, and an
    error taken for the whole group could hide an answer of ``fail``.

    It has compared a record only when it has compared every group ``evaluation_batches.all_evaluation_batches`` gives
    for it, which this function cannot see.

    Raises ``ValueError`` when ``outcomes`` holds more or fewer, when ``group`` names an evaluation twice or one
    that is not decided again, or when an outcome is a failure of the server's own process."""
    if len(outcomes) != len(group):
        raise ValueError(ONE_OUTCOME_FOR_EACH)
    events = car.events_if_listed
    decided_again = {index for index, event in enumerate(events) if is_decided_again(event)}
    if len(set(group)) != len(group) or not decided_again.issuperset(group):
        raise ValueError(NOT_DECIDED_AGAIN)
    return [
        PolicyResultDifference(index, field)
        for index, outcome in zip(group, outcomes, strict=True)
        for field in _differences_of(events[index], outcome)
    ]


def policy_result_differences(
    car: CAR, outcomes: Sequence[PolicyAnswer | EvaluatorFailure], *, stage: Stage | None = None
) -> list[PolicyResultDifference]:
    """Every value of every evaluation of ``car`` decided again that differs from what the server got, event by event
    in the order the evaluations run (``evaluation_batches.decided_again_order``), as ``group_result_differences`` gives
    them for one group, with the same rule for a group that is run again. ``outcomes`` holds one outcome for each
    evaluation decided again, in that order, and it raises ``ValueError`` as that function does.

    ``stage`` compares the evaluations of that stage alone, and ``outcomes`` then holds one outcome for each of those;
    None, the default, compares every stage's. A value that names no stage raises ``ValueError``."""
    return group_result_differences(car, decided_again_order(car, stage=stage), outcomes)
