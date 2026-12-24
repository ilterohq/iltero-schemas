"""What the server served one stage of an image run, and how the record's own copies are held against it.

A value only the server holds is never taken from the record's copy: the reference time, the environment's production
flag and allowed pipeline definitions, the build or external image the server accepted, the approvals, the commit
review, the earlier evaluations, the commit and pipeline it verified and the answer about the build's attestation all
come from ``ServedStageParts``. Where the record keeps a copy, the copy must be what was served.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.change_types.image.deploy import ImageDeploy
from iltero_schemas.change_types.image.evaluation_input_problems import EvaluationInputProblem, NotBuilt
from iltero_schemas.change_types.image.scan_files import same_time
from iltero_schemas.models.common.json_of import json_of
from iltero_schemas.models.common.server_held_parts import VerifiedSource
from iltero_schemas.profiles.stage import SERVER_HELD_PARTS

if TYPE_CHECKING:
    from iltero_schemas.models.common.assertion import Stage
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.commit_review import CommitReview
    from iltero_schemas.models.common.context_parts import Environment
    from iltero_schemas.models.common.server_held_parts import (
        Approvals,
        AttestationOutcome,
        Evaluations,
    )
    from iltero_schemas.models.common.unknown_markers import NotSuppliedByTheServer
    from iltero_schemas.models.image.deploy import AcceptedBuild
    from iltero_schemas.models.image.external_images import AcceptedExternalImage

__all__ = ["SERVED_IN_EVERY_TRACKED_STAGE", "ServedStageParts", "served_problems"]

# The parts a tracked stage's input holds that its reply must give, when the stage's input carries them.
SERVED_IN_EVERY_TRACKED_STAGE = ("verified_source", "attestation_outcome", "evaluations", "approvals", "commit_review")


@dataclass(frozen=True)
class ServedStageParts:
    """What the server served one stage of one run.

    A part is the marker ``NotSuppliedByTheServer`` when the server could not supply it, and None when the server
    served none: a stage whose input does not carry it, or a deploy with no accepted build or no accepted external
    image. ``reference_time`` is when the reply was issued (a build's: when its token was). At an image deploy's
    post-deploy and post-verify stages, the environment and the accepted build or accepted external image are the ones
    the server served at pre-deploy, and the stage's other parts are None. Nothing has a default: a caller names every
    part."""

    run_id: str
    unit: str
    stage: Stage
    reference_time: str | None
    verified_source: VerifiedSource | NotSuppliedByTheServer | None
    attestation_outcome: AttestationOutcome | NotSuppliedByTheServer | None
    evaluations: Evaluations | NotSuppliedByTheServer | None
    approvals: Approvals | NotSuppliedByTheServer | None
    commit_review: CommitReview | NotSuppliedByTheServer | None
    accepted_build: AcceptedBuild | None
    accepted_external_image: AcceptedExternalImage | None
    environment: Environment | None


def _no_reply(car: CAR, stage: Stage, carried: frozenset[str]) -> list[NotBuilt]:
    where = f"stages.{stage.value}"
    bound = ACTIVITIES[car.change.activity].server_reference_times.get(stage)
    if bound == "reply_issued_at" and car.stages[stage].reference_time.source == "server":
        return [NotBuilt(EvaluationInputProblem.reference_time_of_no_reply, f"{where}.reference_time")]
    needs_a_reply = bool(carried & SERVER_HELD_PARTS) or isinstance(car.change, ImageDeploy)
    return [NotBuilt(EvaluationInputProblem.no_reply_was_served, where)] if needs_a_reply else []


def _differs(where: str) -> NotBuilt:
    return NotBuilt(EvaluationInputProblem.served_part_differs_from_the_record, where)


def _not_held(where: str) -> NotBuilt:
    return NotBuilt(EvaluationInputProblem.served_reply_not_held, where)


def _reference_time_problems(car: CAR, stage: Stage, served: ServedStageParts) -> list[NotBuilt]:
    where = f"stages.{stage.value}.reference_time"
    if ACTIVITIES[car.change.activity].server_reference_times.get(stage) is None:
        return []
    record = car.stages[stage].reference_time
    if served.reference_time is None:
        return [_not_held(where)]
    if record.source != "server" or not same_time(record.value, served.reference_time):
        return [_differs(where)]
    return []


def _copy_problems(car: CAR, stage: Stage, served: ServedStageParts, carried: frozenset[str]) -> list[NotBuilt]:
    """The parts the record keeps a copy of that are not what was served."""
    record = car.stages[stage]
    found: list[NotBuilt] = []
    for part in ("approvals", "commit_review"):
        given = getattr(served, part)
        if part in carried and given is not None and json_of(given) != json_of(getattr(record, part)):
            found.append(_differs(f"stages.{stage.value}.{part}"))
    source = served.verified_source
    recorded = car.subject.source
    if isinstance(source, VerifiedSource) and (
        source.commit != recorded.commit.sha
        or (recorded.repository is not None and source.repository != recorded.repository.name)
    ):
        found.append(_differs("subject.source"))
    return found


def _deploy_problems(car: CAR, served: ServedStageParts) -> list[NotBuilt]:
    """What a deploy's input takes from the server besides its stage parts: the environment, and the accepted build or
    external image."""
    body = car.change
    if not isinstance(body, ImageDeploy):
        return []
    found: list[NotBuilt] = []
    if served.environment is None:
        found.append(_not_held("subject.environment"))
    elif json_of(served.environment) != json_of(car.subject.environment):
        found.append(_differs("subject.environment"))
    if json_of(served.accepted_build) != json_of(body.build):
        found.append(_differs("change.build"))
    if json_of(served.accepted_external_image) != json_of(body.accepted_external_image):
        found.append(_differs("change.accepted_external_image"))
    return found


def served_problems(car: CAR, stage: Stage, served: ServedStageParts | None, carried: frozenset[str]) -> list[NotBuilt]:
    """Every reason the server-held parts the stage's input carries cannot be had from ``served``, or do not agree with
    the record's copies; none for a run the tool opened, which was served nothing."""
    if car.run.opened_by != "server":
        return []
    if served is None:
        return _no_reply(car, stage, carried)
    found = _reference_time_problems(car, stage, served)
    found += [
        _not_held(f"stages.{stage.value}.{part}")
        for part in SERVED_IN_EVERY_TRACKED_STAGE
        if part in carried and getattr(served, part) is None
    ]
    return found + _copy_problems(car, stage, served, carried) + _deploy_problems(car, served)
