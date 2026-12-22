"""Where the policy results a server decided again differ from the ones a record states.

A server that opened a run decides again each evaluation of a record that ``evaluation_batches.is_decided_again``
selects, from the input the record keeps and the assertion of the bundle it served. ``policy_result_differences``
compares what it got with what the record states, in four values (``evaluation_fields``): the status, the reason for
it, the policy's own reason and its observations. The observations are compared by their canonical JSON (RFC 8785), so
``true`` and ``1`` differ.

A failure of the evaluator process (a timeout, running out of memory, a crash) depends on the machine. A record's
evaluation that is an error for one of those is matched by a server answer only when the server's process ran beyond
the limits the record names (``ServerOutcome.beyond_runner_limits``), finished, and answered ``pass`` or
``not_applicable``: the evaluation could have failed for the program that ran it. An answer of ``fail`` or ``unknown``
differs, whatever the limits, and the record is refused, so the pipeline runs again. Within the limits any server answer
differs. A pass, fail or unknown the record states is never matched by an answer that differs, whatever the limits.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal, get_args

from iltero_schemas.canonical.common.encoding import canonical_bytes
from iltero_schemas.models.common.evaluation_batches import decided_again_order
from iltero_schemas.models.common.evaluation_fields import EvaluationFields, evaluation_fields
from iltero_schemas.models.common.event import EvaluationLimits
from iltero_schemas.opa.limits import NO_MEMORY_LIMIT_KIND
from iltero_schemas.opa.output import EvaluatorFailure, PolicyAnswer

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR

__all__ = [
    "ANSWERS_THAT_MATCH_A_PROCESS_FAILURE",
    "DifferingField",
    "FIELDS",
    "PROCESS_FAILURE_REASONS",
    "PolicyResultDifference",
    "ServerOutcome",
    "beyond_the_limits_of",
    "policy_result_differences",
]

# The errors a record states for a process that failed, which depend on the machine it ran on.
PROCESS_FAILURE_REASONS = frozenset({"evaluator_timeout", "evaluator_memory_limit", "evaluator_crash"})
# The server answers a record's process failure may match when the server ran beyond the record's limits.
ANSWERS_THAT_MATCH_A_PROCESS_FAILURE = frozenset({"pass", "not_applicable"})
DifferingField = Literal["status", "status_reason", "policy_reason", "observations"]
FIELDS: tuple[DifferingField, ...] = get_args(DifferingField)


@dataclass(frozen=True)
class ServerOutcome:
    """What the server's evaluator gave for one evaluation, and whether its process took longer than the record's
    ``timeout_seconds``, or used more memory than the record's ``memory_limit`` where that names a limit, and still
    finished within the server's own budget (``opa.limits.SERVER_EVALUATOR_TIMEOUT_SECONDS`` and
    ``SERVER_EVALUATOR_MEMORY_BYTES``). Memory never counts where the record's memory limit kind is ``none``: the
    program had no limit to exceed (``beyond_the_limits_of``)."""

    outcome: PolicyAnswer | EvaluatorFailure
    beyond_runner_limits: bool


@dataclass(frozen=True)
class PolicyResultDifference:
    """One value of one evaluation that differs: the index of the event in the record, and the value's name (one of
    ``FIELDS``)."""

    event_index: int
    field: DifferingField


def beyond_the_limits_of(limits: EvaluationLimits, seconds: float, peak_memory_bytes: int | None) -> bool:
    """Whether a process that ran for ``seconds`` and used at most ``peak_memory_bytes`` of memory (None when the server
    did not measure it) went beyond the limits a record names: its timeout, or its memory limit where the record's
    memory limit kind is not ``none``."""
    memory = limits.memory_limit
    over_memory = (
        memory.kind != NO_MEMORY_LIMIT_KIND
        and memory.bytes is not None
        and peak_memory_bytes is not None
        and peak_memory_bytes > memory.bytes
    )
    return seconds > limits.timeout_seconds or over_memory


def _bytes_of(fields: EvaluationFields, field: DifferingField) -> bytes:
    return canonical_bytes(getattr(fields, field))


def policy_result_differences(car: CAR, outcomes: Sequence[ServerOutcome]) -> list[PolicyResultDifference]:
    """Every value of every evaluation of ``car`` decided again that differs from what the server got, event by event
    in the order the evaluations run (``evaluation_batches.decided_again_order``), the four values in the order of
    ``FIELDS``. ``outcomes`` holds one outcome for each evaluation decided again, in that order; ``ValueError`` when it
    holds more or fewer."""
    indices = decided_again_order(car)
    if len(outcomes) != len(indices):
        raise ValueError("the server gives one outcome for each evaluation it decides again")
    found: list[PolicyResultDifference] = []
    for index, server in zip(indices, outcomes, strict=True):
        event = car.events_if_listed[index]
        stated = EvaluationFields(
            event.evaluation.status,
            event.evaluation.status_reason,
            event.evaluation.policy_reason,
            event.evaluation.observations,
        )
        got = evaluation_fields(server.outcome, event.subject.kind, event.subject.key)
        if (
            stated.status == "error"
            and stated.status_reason in PROCESS_FAILURE_REASONS
            and isinstance(server.outcome, PolicyAnswer)
            and server.beyond_runner_limits
            and server.outcome.status in ANSWERS_THAT_MATCH_A_PROCESS_FAILURE
        ):
            continue
        found += [
            PolicyResultDifference(index, field)
            for field in FIELDS
            if _bytes_of(stated, field) != _bytes_of(got, field)
        ]
    return found
