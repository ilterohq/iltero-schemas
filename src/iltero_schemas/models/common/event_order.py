"""The one order a record lists the evaluations of its stages in, so that two programs that write the same
evaluations write the same list.

Within a stage, evaluations are in strictly increasing order of the assertion's id, its version, its document digest,
the subject's key (no subject sorts first, as the empty text) and the name of the evaluator that ran, each compared as
text. A stage holds one version and one document digest of an assertion. The list as a whole is grouped by stage, in
the order the stages run.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from iltero_schemas.models.common.assertion import Stage

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence

    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.event import AssuranceEvent

__all__ = [
    "check_event_order",
    "event_order",
    "events_order_problem",
    "one_version_of_each_assertion_problem",
    "sorted_events",
]

_STAGE_ORDER = list(Stage)


def event_order(event: AssuranceEvent) -> tuple[str, str, str, str, str]:
    """Where an evaluation comes among those of its stage: its assertion's id, version and document digest, its
    subject's key (empty when it has none) and the name of the evaluator that ran (``none`` when none ran)."""
    return (
        event.assertion.id,
        event.assertion.version,
        event.assertion.digest,
        event.subject.key or "",
        event.engine,
    )


def sorted_events(events: Iterable[AssuranceEvent]) -> list[AssuranceEvent]:
    """``events`` in the order a record lists them: grouped by stage, in the order the stages run, and within a stage in
    the order of ``event_order``."""
    return sorted(events, key=lambda event: (_STAGE_ORDER.index(event.evaluation.stage), event_order(event)))


def one_version_of_each_assertion_problem(events: Sequence[AssuranceEvent]) -> str | None:
    """Why the evaluations of one stage hold an assertion in more than one version or document, or None."""
    held: dict[str, tuple[str, str]] = {}
    for event in events:
        if held.setdefault(event.assertion.id, (event.assertion.version, event.assertion.digest)) != (
            event.assertion.version,
            event.assertion.digest,
        ):
            return f"a stage holds one version and one document of {event.assertion.id}"
    return None


def events_order_problem(events: Sequence[AssuranceEvent]) -> str | None:
    """Why the evaluations of one stage are not in strictly increasing order, or None."""
    keys = [event_order(event) for event in events]
    if any(earlier >= later for earlier, later in zip(keys, keys[1:], strict=False)):
        return (
            "the evaluations of a stage are in increasing order of assertion id, version, document digest, subject "
            "key and evaluator, with none repeated"
        )
    return None


def check_event_order(car: CAR) -> None:
    """Raise ``ValueError`` unless each stage holds one version and one document of each assertion and lists its
    evaluations in the order of ``event_order``."""
    for stage in car.stages:
        events = [event for event in car.events_if_listed if event.evaluation.stage is stage]
        for problem in (one_version_of_each_assertion_problem(events), events_order_problem(events)):
            if problem is not None:
                raise ValueError(f"the {stage.value} stage: {problem}")
