"""The targets of the rules a stage evaluated, from the documents the stage kept."""

from __future__ import annotations

from typing import TYPE_CHECKING

from iltero_schemas.models.common.assertion import Stage, Target
from iltero_schemas.models.common.kept_assertions import kept_target
from iltero_schemas.models.iac.runtime_record_rows import row_events

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.kept_files import KeptFiles

__all__ = ["stage_targets"]


def stage_targets(car: CAR, stage: Stage, files: KeptFiles) -> tuple[list[Target], list[int]]:
    """The target of every rule ``stage`` evaluated, whatever result it reached, built-ins, rules written by hand and
    assertions an exception covers included, each once however many evaluations cite it, and the positions of the
    record's events whose document the kept files do not give."""
    found: list[Target] = []
    missing: list[int] = []
    read: dict[tuple[str, str, str, str], Target | None] = {}
    # A runtime check's record lists no event: each row of its checks names the assertion its evaluations are of.
    for index, event in enumerate([*car.events_if_listed, *row_events(car)]):
        if event.evaluation.stage is not stage:
            continue
        cite = (event.assertion.id, event.assertion.version, event.assertion.digest, event.provenance.assertion_source)
        if cite not in read:
            read[cite] = kept_target(event, files)
            if (target := read[cite]) is not None:
                found.append(target)
        if read[cite] is None:
            missing.append(index)
    return found, missing
