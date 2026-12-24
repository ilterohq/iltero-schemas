"""Which evaluations of a record are decided again, and how they are grouped into evaluator processes.

An evaluation is decided again when the evaluator that ran it was the Open Policy Agent (OPA) over a bundle, and it was
given an input: the server can then run the same assertion over the same input. An evaluation no evaluator ran, one a
scanner's report decided, and one with no input (a subject not in scope) is not. The server decides again each
evaluation the evaluator ran over an input, whatever status it states: a pass, a fail, an unknown or an error.

The evaluator is given the inputs of one assertion in groups (``opa.limits.EVALUATIONS_PER_PROCESS``), and a failure of
the process is the answer to each input of its group. So the server runs the groups the same way, and
``evaluation_batches`` gives them in the order the processes run. At each stage, the stage's own assertions run first,
sorted by id and version, each over its inputs in the order of the record's events; no group holds the inputs of
two assertions. At the post-verify stage, the checks the plan stage postponed run after them: their assertions sorted by
id, version and document digest, each over its inputs in the order the plan stage lists its postponed checks.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from iltero_schemas.models.common.accepted_record import (
    NOT_COUNTED_FOR_THIS_ACTIVITY,
    PolicyResultsDecidedAgain,
    ScannerResultsCounted,
)
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.change_type import IAC_CHANGE_ACTIVITY
from iltero_schemas.models.common.event import AssuranceEvent, OpaEvaluator
from iltero_schemas.models.common.event_reasons import NO_EVALUATOR_REASONS
from iltero_schemas.models.common.fields import RUN_STAGES
from iltero_schemas.models.iac.runtime_record_rows import record_rows
from iltero_schemas.models.iac.scanner_evaluator import ScannerEvaluator
from iltero_schemas.opa.limits import EVALUATIONS_PER_PROCESS

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR

__all__ = [
    "all_evaluation_batches",
    "decided_again_order",
    "evaluation_batches",
    "evaluation_counts",
    "is_decided_again",
    "policy_results_when_decided_again",
    "scanner_results_when_counted",
]


def is_decided_again(event: AssuranceEvent) -> bool:
    """Whether the server decides ``event`` again: OPA ran it over a bundle, with an input."""
    provenance = event.provenance
    return (
        isinstance(provenance.evaluator, OpaEvaluator)
        and provenance.bundle is not None
        and provenance.input_digest is not None
    )


def _cut(indices: list[int]) -> list[list[int]]:
    """``indices`` in groups of at most ``EVALUATIONS_PER_PROCESS``."""
    return [
        indices[start : start + EVALUATIONS_PER_PROCESS] for start in range(0, len(indices), EVALUATIONS_PER_PROCESS)
    ]


def evaluation_batches(car: CAR, stage: Stage) -> list[list[int]]:
    """The indices in the record's events of the evaluations decided again at ``stage``, in groups, in the order the
    evaluator processes run (see the module's description). A stage that ran no evaluator has no group."""
    own: dict[tuple[str, str], list[int]] = {}
    settling: dict[tuple[str, str, str], list[tuple[int, int]]] = {}
    plan = car.stages.get(Stage.PLAN)
    postponed = [] if stage is not Stage.POST_VERIFY or plan is None else list(plan.postponed_checks or [])
    order = {check.key: place for place, check in enumerate(postponed)}
    for index, event in enumerate(car.events_if_listed):
        if event.evaluation.stage is not stage or not is_decided_again(event):
            continue
        assertion = event.assertion
        place = order.get((assertion.id, assertion.version, assertion.digest, event.subject.key or ""))
        if place is None:
            own.setdefault((assertion.id, assertion.version), []).append(index)
        else:
            settling.setdefault((assertion.id, assertion.version, assertion.digest), []).append((place, index))
    batches = [batch for name in sorted(own) for batch in _cut(own[name])]
    for name in sorted(settling):
        batches += _cut([index for _place, index in sorted(settling[name])])
    return batches


def all_evaluation_batches(car: CAR) -> list[list[int]]:
    """The groups of every evaluation decided again, in the order the evaluator processes run: stage by stage in the
    order of the lifecycle, each stage's groups one after the other."""
    held = {stage.value for stage in car.stages}
    return [batch for name in RUN_STAGES if name in held for batch in evaluation_batches(car, Stage(name))]


def decided_again_order(car: CAR) -> list[int]:
    """The indices in the record's events of every evaluation decided again, in the order evaluator processes run."""
    return [index for batch in all_evaluation_batches(car) for index in batch]


def evaluation_counts(car: CAR) -> tuple[int, int, int, int]:
    """How many evaluations the record holds, how many the server decides again, how many a scanner's report decided
    and how many no input was built for or no evaluator ran: in this order."""
    rows = record_rows(car)
    if rows is not None:
        # A runtime check's record lists no event: each evaluation is a scanner's or none was run, and none is decided
        # again by the server.
        scanners = sum(
            outcome.count
            for row in rows
            for outcome in row.outcomes
            if outcome.status_reason not in NO_EVALUATOR_REASONS
        )
        total = sum(row.evaluations for row in rows)
        return total, 0, scanners, total - scanners
    events = car.events_if_listed
    again = sum(is_decided_again(event) for event in events)
    scanners = sum(isinstance(event.provenance.evaluator, ScannerEvaluator) for event in events)
    return len(events), again, scanners, len(events) - again - scanners


def policy_results_when_decided_again(car: CAR) -> PolicyResultsDecidedAgain:
    """What a server that decided again every evaluation it selects, and got the same results, states for ``car``:
    ``same_results``, or ``no_result_to_decide_again`` for a record that holds no such evaluation."""
    return "same_results" if evaluation_counts(car)[1] else "no_result_to_decide_again"


def scanner_results_when_counted(car: CAR) -> ScannerResultsCounted:
    """What a server that counted the scanner results of ``car``, and found them the record's, states: ``counted`` for
    a record of an ``iac_change`` run that holds a result a scanner decided, ``no_scanner_results`` for one that holds
    none, and ``not_counted_for_this_activity`` for a record of any other run."""
    if car.change.activity != IAC_CHANGE_ACTIVITY:
        return NOT_COUNTED_FOR_THIS_ACTIVITY
    counted = any(isinstance(event.provenance.evaluator, ScannerEvaluator) for event in car.events_if_listed)
    return "counted" if counted else "no_scanner_results"
