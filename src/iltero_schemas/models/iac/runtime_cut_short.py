"""The order a runtime stage keeps its evaluations in when its reading holds more than it may list.

A stage cut short lists the first evaluations in this order and drops the rest, so which evaluations are dropped is
never the writer's choice. A reader that works the evaluations out again from the files the stage kept accepts one it
did not find only when the stage says it was cut short and the evaluation comes after every one the stage listed
(``dropped_problems``). An assertion with no evaluation listed at all is not looked at, whether the stage was cut
short or not, since the reader starts from the evaluations a stage lists; the stage is incomplete.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final

from iltero_schemas.models.common.event import AssuranceEvent, OpaEvaluator
from iltero_schemas.models.iac.runtime_resolutions import BOTH_CUT_SHORT_REASON

# What a runtime stage names as the reason its list of evaluations was cut short (``models.iac.runtime_resolutions``
# holds the reasons that name its resolutions).
CUT_SHORT_REASON: Final = "evaluations_over_the_limit"
# The order of statuses a stage cut short keeps its evaluations in: what failed first, then what could not be decided,
# then what passed or did not apply.
CUT_SHORT_STATUS_ORDER: Final = ("fail", "error", "unknown", "not_evaluated", "pass", "not_applicable")
# What an evaluation is placed by before the evaluator that ran it: its status, its assertion id and its subject key
# (empty for an evaluation without a subject).
Place = tuple[int, str, str]


def cut_short_order(event: AssuranceEvent) -> tuple[int, str, str, str, str, str]:
    """Where an evaluation comes among those a runtime stage keeps when its reading holds more than it may list: by
    status in the order of ``CUT_SHORT_STATUS_ORDER``, then by assertion id, subject key (none sorts first), and the
    evaluator that ran (its engine, ``none`` when none ran, its version and its binary digest, each empty when it names
    none), each compared as text. The first ``MAX_RUNTIME_EVENTS`` in this order are kept, so which evaluations are
    dropped is never the writer's choice."""
    evaluator = event.provenance.evaluator
    return (
        CUT_SHORT_STATUS_ORDER.index(event.evaluation.status),
        event.assertion.id,
        event.subject.key or "",
        event.engine,
        (evaluator.version if evaluator is not None else None) or "",
        (evaluator.digest if isinstance(evaluator, OpaEvaluator) else None) or "",
    )


def place_of(status: str, assertion_id: str, subject_key: str | None) -> Place:
    """The place of an evaluation that was not listed, from what it would have said."""
    return CUT_SHORT_STATUS_ORDER.index(status), assertion_id, subject_key or ""


def cut_short_for_evaluations(reason: str | None) -> bool:
    """Whether ``reason`` says the list of evaluations was cut short, with or without the resolutions."""
    return reason in (CUT_SHORT_REASON, BOTH_CUT_SHORT_REASON)


def dropped_problems(
    listed: Sequence[AssuranceEvent],
    cut_short: bool,
    limit: int | None,
    dropped: Sequence[tuple[Place, tuple[str, str]]],
) -> list[tuple[str, str]]:
    """The problems of the evaluations a stage did not list, each with its place and the problem that names it: all of
    them, unless the stage was cut short for its evaluations (``cut_short``), lists exactly its ``limit``, and each
    dropped evaluation comes after every one it listed."""
    last = max((cut_short_order(event)[:3] for event in listed), default=None)
    honest = cut_short and limit == len(listed) and last is not None
    return [problem for place, problem in dropped if not (honest and last is not None and place > last)]
